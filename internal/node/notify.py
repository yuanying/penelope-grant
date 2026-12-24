"""Observe authenticated SSH transports, never run on the login path."""
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).parent


def timestamp(seconds=None):
    when = time.time() if seconds is None else seconds
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec='seconds')


def deliver(principal, message):
    # Do not redirect, log the response or propagate exceptions containing a URL.
    try:
        hook = urlsplit((ROOT / 'webhook').read_text())
        conn = http.client.HTTPSConnection(hook.hostname, timeout=5)
        try:
            data = json.dumps({'text': f'{principal} {message}'}).encode()
            conn.request('POST', hook.path, data, {'Content-Type': 'application/json'})
            response = conn.getresponse()
            return response.status == 200 and response.read(16).strip() == b'ok'
        finally:
            conn.close()
    except Exception:
        return False


def accepted_pattern(user):
    return r'^Accepted \S+ for ' + re.escape(user) + ' '


def monitor_start(pid):
    # The privileged sshd monitor logs Accepted and lives for the transport,
    # including -N. A forced disconnect need not log a matching close message.
    proc = Path('/proc') / pid
    try:
        fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
        if fields[0] != 'Z' and (proc / 'comm').read_text().strip() in ('sshd', 'sshd-session'):
            return fields[19]  # field 22 (starttime), to distinguish reused PIDs
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


class Outbox:
    def __init__(self, path, limit=256):
        self.path = path
        self.limit = limit
        self.data = json.loads(path.read_bytes()) if path.exists() else {}
        self.pending = self.data.setdefault('pending', [])
        self.active = self.data.setdefault('active', [])
        self.data.setdefault('dropped', 0)

    def save(self):
        # Cursor, live transports and pending deliveries must advance together.
        tmp = self.path.with_suffix('.tmp')
        with tmp.open('w') as f:
            json.dump(self.data, f)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(self.path)

    def append(self, message):
        if len(self.pending) >= self.limit:
            self.pending.pop(0)
            self.data['dropped'] += 1
        self.pending.append(message)

    def next_message(self):
        if self.pending:
            dropped = self.data['dropped']
            return (f'dropped={dropped}\n' if dropped else '') + self.pending[0]
        return None

    def ack(self):
        self.pending.pop(0)
        self.data['dropped'] = 0
        self.save()

    def accept(self, user, entry):
        cursor = entry['__CURSOR']
        if self.data.get('cursor') == cursor:
            return
        self.data['cursor'] = cursor
        message = entry['MESSAGE']
        if isinstance(message, list):  # journalctl encodes non-printable bytes as an array
            message = bytes(message).decode('utf-8', errors='replace')
        if not re.match(accepted_pattern(user), message):
            return
        match = re.match(r'Accepted publickey for ' + re.escape(user) +
                         r' from ([0-9a-fA-F:.]+) port (\d+) ssh2: \S+-CERT '
                         r'(SHA256:[A-Za-z0-9+/]+) ID ([a-z0-9-]+/[a-z0-9-]+) \(serial ',
                         message)
        if match:
            address, port, fingerprint, key_id = match.groups()
            details = f'from={address} port={port} id={key_id} {fingerprint}'
            ca = re.fullmatch(r'\d+\) CA ([A-Z0-9-]+ SHA256:[A-Za-z0-9+/]+)', message[match.end():])
            if ca:
                details += f' ca={ca[1]}'
        else:
            details = 'details=unparsed ノードの journal を確認してください'
        when = timestamp(int(entry['__REALTIME_TIMESTAMP']) / 1000000)
        self.append(f'login {when} {details}')
        if len(self.active) >= self.limit:
            self.data['dropped'] += 1  # no space to track this end
            return
        pid = entry['_PID']
        self.active.append([entry['_BOOT_ID'], pid, monitor_start(pid), details])

    def reap(self, boot):
        for item in self.active.copy():
            original_boot, pid, start, details = item
            if original_boot != boot or not start or monitor_start(pid) != start:
                self.append(f'end {timestamp()} {details}')
                self.active.remove(item)


def watch(principal):
    user = ROOT.name
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-', '')
    queue = Outbox(ROOT / 'notify.json')
    # --cursor includes the last record. Skip that exact cursor, not the first
    # available record (the old cursor may have rotated out of the journal).
    journal = subprocess.Popen([
        'journalctl', '-q', '-f', '--no-tail', '-o', 'json', '--all',
        '--output-fields=MESSAGE,_PID,_BOOT_ID',
        '--cursor=' + queue.data['cursor'], '--grep=' + accepted_pattern(user),
        '_UID=0', 'SYSLOG_IDENTIFIER=sshd', 'SYSLOG_IDENTIFIER=sshd-session',
    ], stdout=subprocess.PIPE)
    fragment = b''
    retry = 0
    while True:
        before = len(queue.active)
        ready = select.select([journal.stdout], [], [], 1)[0]
        if ready:
            chunk = os.read(journal.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError('journal stream ended')
            *rows, fragment = (fragment + chunk).split(b'\n')
            for row in rows:
                queue.accept(user, json.loads(row))
        queue.reap(boot)
        if ready or before != len(queue.active):
            queue.save()
        if queue.pending and time.monotonic() >= retry:
            if deliver(principal, queue.next_message()):
                queue.ack()
                retry = time.monotonic() + 1
            else:
                retry = time.monotonic() + 5


if __name__ == '__main__':
    principal = (ROOT / 'principals').read_text().strip()
    if sys.argv[1:] == ['test']:
        sys.exit(0 if deliver(principal, 'test ' + timestamp()) else 1)
    watch(principal)
