"""Run from stdin under sudo, with the original admin channel open until commit."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

SSH = Path('/etc/ssh')
BASE = SSH / 'penelope-grant'
DROP = SSH / 'sshd_config.d'
SUDO = Path('/etc/sudoers.d')
UNITS = Path('/etc/systemd/system')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, check=True):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, errors='replace', timeout=30)
    if check and result.returncode:
        raise RuntimeError(f'{args[0]}: {result.stderr[:500]}')
    return result.stdout


def send(event, *lines):
    print(json.dumps(dict(Event=event, Lines=lines)))


def expect(value):
    require(select.select([sys.stdin], [], [], 90)[0], 'timeout')
    require(json.loads(sys.stdin.readline()) == value, 'cancelled')


def receive_webhook():
    send('webhook')
    try:
        require(select.select([sys.stdin], [], [], 90)[0], 'timeout')
        value = json.loads(sys.stdin.readline())
        if re.fullmatch(r'https://hooks\.slack\.com/services/[\w-]+/[\w-]+/[\w-]+', value, re.ASCII):
            return value.encode()
    except Exception:
        pass
    raise RuntimeError('Slack Incoming Webhook URL が不正または未入力です')


def directory(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            f'unsafe directory: {path}')
    return st.st_ino


def read(path, mode):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == mode, f'unsafe file: {path}')
    return path.read_bytes()


def replace(path, data, mode):
    if data is None:
        path.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            name.replace(path)
        finally:
            name.unlink(missing_ok=True)
    require(read(path, mode) == data, f'write verification failed: {path}')
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def key_lines(path, mode):
    data = read(path, mode)
    if not data:
        return []
    lines = data[:-1].split(b'\n')
    require(data.endswith(b'\n') and all(re.fullmatch(
        rb'(?:ssh-ed25519|sk-ecdsa-sha2-nistp256@openssh.com) [A-Za-z0-9+/]+=*', line)
        for line in lines), f'invalid key list: {path}')
    # OpenSSH skips lines it cannot parse. Check the count, not just its exit.
    checked = subprocess.run(['ssh-keygen', '-l', '-f', '-'], input=data,
                             capture_output=True, timeout=30)
    require(checked.returncode == 0 and len(checked.stdout.splitlines()) == len(lines),
            f'invalid public key: {path}')
    return lines


@contextlib.contextmanager
def attempt(errors, step):
    try:
        yield
    except Exception as err:
        errors.append(f'{step}: {err}')


def account(user):
    try:
        return pwd.getpwnam(user)
    except KeyError:
        return None


def sessions(uid):
    for line in run('loginctl', 'list-sessions', '--no-legend', '--no-pager').splitlines():
        fields = line.split()
        require(len(fields) >= 3 and fields[1].isdigit(), 'cannot read session list')
        if int(fields[1]) == uid:
            return True
    return False


def process_ids(proc):
    status = (proc / 'status').read_bytes()
    ids = re.search(rb'^Uid:\s+(.+)$', status, re.M)[1].split()
    return {int(value) for value in ids}, b'\nState:\tZ' in status


def available_uid():
    used = {p.pw_uid for p in pwd.getpwall()}
    for proc in Path('/proc').iterdir():
        if proc.name.isdecimal():
            with contextlib.suppress(FileNotFoundError, ProcessLookupError):
                used.update(process_ids(proc)[0])
    # Stay below systemd's dynamically allocated ranges, away from the
    # usual first few local accounts and common container defaults.
    for uid in range(59999, 58999, -1):
        if uid not in used:
            return uid
    raise RuntimeError('no free UID')


def processes(user, uid, sockets, kill):
    # An SSH transport without a channel may never have opened a PAM
    # session. Only the authenticated child gets the user@... title.
    title = re.compile(rb'^sshd(?:-session)?: ' + user.encode() + rb'(@| \[priv\])')
    remaining = set()
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            with contextlib.ExitStack() as stack:
                fd = os.pidfd_open(int(proc.name))
                stack.callback(os.close, fd)
                ids, zombie = process_ids(proc)
                if zombie:
                    continue
                login = int((proc / 'loginuid').read_text()) == uid
                ssh = None
                if not login:
                    match = title.match((proc / 'cmdline').read_bytes())
                    if match:
                        exe = proc / 'exe'
                        for path in ('/usr/sbin/sshd', '/usr/lib/openssh/sshd-session'):
                            if os.path.exists(path) and os.path.samefile(exe, path):
                                ssh = match[1]
                                break
                    if uid not in ids and not ssh:
                        continue
                remaining.add(proc.name)
                # Numeric UID alone may belong to a container. A privileged
                # monitor also exists before authentication; track its sockets
                # but let it exit with the authenticated child.
                if not login and not ssh:
                    continue
                for link in (proc / 'fd').iterdir():
                    try:
                        match = re.fullmatch(r'socket:\[(\d+)\]', os.readlink(link))
                    except FileNotFoundError:
                        continue
                    if match:
                        sockets.add(match[1])
                if kill and (login or ssh == b'@'):
                    groups = (proc / 'cgroup').read_text()
                    service = re.search(r'/system\.slice/([^/\n]+\.service)(?:/|$)', groups, re.M)
                    if not service or service[1] in ('ssh.service', 'sshd.service'):
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
        except (ProcessLookupError, FileNotFoundError):
            if proc.exists() and (proc / 'status').exists():
                # Missing loginuid is not evidence that a process is ours.
                remaining.add(proc.name)
    return remaining


def tcp_alive(sockets):
    # A socket may still be held by another process after its original
    # owner disappeared. Check the kernel TCP tables, not just ps output.
    for table in ('tcp', 'tcp6'):
        path = Path('/proc/net') / table
        if table == 'tcp6' and not path.exists() and not Path('/proc/net/if_inet6').exists():
            continue
        lines = path.read_text().splitlines()
        require(lines and 'inode' in lines[0], f'cannot inspect {table}')
        if any(row.split()[9] in sockets for row in lines[1:]):
            return True
    return False


def drain(user, uid):
    sockets = set()
    processes(user, uid, sockets, False)
    # terminate-user also reports an error when there is no logind user.
    run('loginctl', 'terminate-user', user, check=False)
    deadline = time.monotonic() + 15
    clean = False
    while time.monotonic() < deadline:
        busy = processes(user, uid, sockets, True)
        connected = tcp_alive(sockets)
        logged_in = sessions(uid)
        if not (busy or connected or logged_in):
            if clean:
                return
            clean = True
        else:
            clean = False
        time.sleep(0.2)
    raise RuntimeError(f'session, process or TCP connection remains; PID: {sorted(busy)}')


def report(since):
    # Include stopped/transient units still present in the journal. With no
    # receipt there is no reliable lower bound: show the entire retained log.
    args = ['--since', '@' + str(since)] if since > 0 else []
    rows = run('journalctl', '-q', '--no-pager', '-o', 'json', '--output-fields=UNIT',
               *args, 'MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5',
               'MESSAGE_ID=39f53479d3a045ac8e11786248231fbf')
    units = {entry['UNIT'] for row in rows.splitlines() if (entry := json.loads(row)).get('UNIT')}
    send('report', '開始した unit / timer（journal に残る範囲）')
    for unit in sorted(units):
        send('report', unit)
    send('report', '現在の timer')
    for line in run('systemctl', 'list-timers', '--all', '--no-pager', '--no-legend').splitlines():
        send('report', line)


class Node:
    def __init__(self, req):
        self.req = req
        self.user = u = req['User']
        self.principal = req['Agent'] + ':' + req['Target']
        self.home = Path('/var/lib/penelope-grant-' + u)
        self.root = BASE / u
        self.state = self.root / 'state.json'
        self.revoked = self.root / 'revoked'
        self.ca = self.root / 'ca.pub'
        self.principals = self.root / 'principals'
        self.sudo = SUDO / ('penelope-grant-' + u)
        self.drop = DROP / ('90-penelope-grant-' + u + '.conf')
        self.hook = self.root / 'webhook'
        self.notifier = self.root / 'notify.py'
        self.queue = self.root / 'notify.json'
        self.unit = UNITS / ('penelope-grant-notify-' + u + '.service')
        self.notify_modes = {self.hook: 0o600, self.notifier: 0o600, self.unit: 0o644}
        self.modes = {**self.notify_modes, self.ca: 0o644, self.principals: 0o644, self.sudo: 0o440,
                      self.drop: 0o644, self.revoked: 0o644, self.state: 0o600}
        self.settings = {
            'AuthenticationMethods': 'publickey', 'AuthorizedKeysFile': 'none',
            'AuthorizedKeysCommand': 'none', 'AuthorizedPrincipalsCommand': 'none',
            'TrustedUserCAKeys': str(self.ca), 'AuthorizedPrincipalsFile': str(self.principals),
            'RevokedKeys': str(self.revoked), 'DisableForwarding': 'yes',
            'PermitTunnel': 'no', 'PermitUserRC': 'no',
        }
        self.issuer = req.get('Kube') is not None
        self.shell = '/bin/bash'
        if self.issuer:
            self.settings['PermitTTY'] = 'no'
            self.program = self.root / 'issuer'
            self.shell = str(self.program)
            self.config = self.root / 'kube.json'
            self.credential = self.root / 'credential'
            self.kubeconfig = self.root / 'kubeconfig'
            self.relay_config = self.root / 'relay-kubeconfig'
            self.relay_credential = self.root / 'relay-credential'
            for path in (*self.notify_modes, self.sudo):
                del self.modes[path]
            self.modes.update({self.program: 0o755, self.config: 0o644, self.kubeconfig: 0o600,
                               self.relay_config: 0o600})
        self.old = {}
        self.uid = None

    def inspect(self):
        for d in (SSH, DROP, SUDO, UNITS, self.home.parent):
            directory(d)
        if os.path.lexists(BASE):
            directory(BASE)
        if os.path.lexists(self.root):
            directory(self.root)
            data = read(self.state, self.modes[self.state])
            meta = json.loads(data)
            require(meta['principal'] == self.principal, 'principal mismatch')
            self.uid = meta['uid']
            self.old[self.state] = data
            # The deny list is append-only mutable data, not a deployment
            # artifact. Its atomic replacement must not depend on a second
            # successful write to state.json.
            lines = key_lines(self.revoked, self.modes[self.revoked])
            self.old[self.revoked] = b''.join(line + b'\n' for line in lines)
            errors = []
            for path, mode in self.modes.items():
                # Either kubeconfig can be absent in an older manifest.
                if self.issuer and path in (self.kubeconfig, self.relay_config) and str(path) not in meta['files']:
                    continue
                # An older deployment may predate notifications entirely.
                if path in self.notify_modes and str(self.unit) not in meta['files']:
                    continue
                if path in (self.state, self.revoked) or not self.uid:
                    continue
                with attempt(errors, str(path)):
                    content = read(path, mode)
                    require(hashlib.sha256(content).hexdigest() == meta['files'][str(path)],
                            'changed outside deploy')
                    self.old[path] = content
            require(not errors, '; '.join(errors))
            if self.uid:
                require(directory(self.home) == meta['home'], 'HOME has changed')
                self.check_user(self.uid)
        for path in self.modes:
            if path not in self.old:
                require(not os.path.lexists(path), f'unmanaged file: {path}')
        if self.issuer:
            require(not os.path.lexists(self.sudo), 'unexpected issuer sudo rule')
            for path, owner, mode in self.credentials():
                if os.path.lexists(path):
                    st = path.lstat()
                    require(self.uid and stat.S_ISREG(st.st_mode) and st.st_uid == owner
                            and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == mode
                            and st.st_size <= 16384, f'unsafe credential: {path}')
        if self.unit in self.old:
            read(self.queue, 0o600)
        else:
            for path in (self.queue, self.queue.with_suffix('.tmp')):
                require(not os.path.lexists(path), f'unmanaged file: {path}')
        if not self.uid:
            require(not account(self.user) and not os.path.lexists(self.home),
                    'unmanaged account or HOME')

    def check_user(self, uid):
        p = account(self.user)
        require(p and p.pw_uid == uid and uid >= 20000 and p.pw_dir == str(self.home)
                and p.pw_gecos == 'penelope-grant-' + self.user
                and p.pw_shell == self.shell, 'account changed')
        require(all(other.pw_name == self.user or
                    (other.pw_uid != uid and Path(other.pw_dir).resolve() != self.home)
                    for other in pwd.getpwall()), 'UID/HOME collision')

    def create(self, uid):
        run('useradd', '-M', '-N', '-g', 'nogroup', '-u', str(uid), '-d', str(self.home),
            '-s', self.shell, '-c', 'penelope-grant-' + self.user,
            '-K', 'SUB_UID_COUNT=0', '-K', 'SUB_GID_COUNT=0', self.user)

    def metadata(self, files, uid):
        hashes = {str(p): hashlib.sha256(data).hexdigest() for p, data in files.items()
                  if p not in (self.state, self.revoked)}
        return json.dumps(dict(principal=self.principal, uid=uid, files=hashes,
                               home=directory(self.home) if uid else None), sort_keys=True).encode()

    def verify(self, active):
        run('sshd', '-t')
        users = {p.pw_name for p in pwd.getpwall()} | {self.user, self.req['Admin'], 'root'}
        for source in self.req['Sources']:
            self.verify_source(active, users, source)

    def verify_source(self, active, users, source):
        for user in sorted(users):
            opts = run('sshd', '-T', '-C', f"user={user},host=x,addr={source}")
            effective = dict(line.split(' ', 1) for line in opts.splitlines() if ' ' in line)
            if active and user == self.user:
                if self.issuer:
                    require(effective.get('forcecommand') == 'none', 'unexpected ForceCommand')
                for key, want in (self.settings | {'UsePAM': 'yes', 'PubkeyAuthentication': 'yes'}).items():
                    require(effective.get(key.lower()) == want, f'{key} not effective for {user}')
            else:
                ca = effective.get('trustedusercakeys')
                # Other managed residents have separate principals and files.
                require(ca == 'none' or (user != self.user and user not in ('root', self.req['Admin'])
                        and ca == str(BASE / user / 'ca.pub') and (BASE / user / 'state.json').is_file()),
                        f'unexpected CA trust: {user}')
                require(str(self.root) + '/' not in opts, f'leaked settings: {user}')

    def append_revocations(self, errors):
        try:
            for path in (SSH, BASE, self.root):
                directory(path)
            lines = key_lines(self.revoked, self.modes[self.revoked])
        except Exception as err:
            raise RuntimeError(f'書き込まず切断だけを試行: {err}') from err
        if self.req['Op'] == 'all':
            keys = [key.encode() for key in self.req['CAs']]
            # Always revoke configured CAs, even if the installed CA file
            # has disappeared or is unsafe to read.
            with attempt(errors, str(self.ca)):
                keys.extend(key_lines(self.ca, self.modes[self.ca]))
        else:
            keys = [self.req['Key'].encode()]
        for key in keys:
            if key not in lines:
                lines.append(key)
        replace(self.revoked, b''.join(line + b'\n' for line in lines), self.modes[self.revoked])

    def revoke(self):
        # Deployment drift must neither prevent containment nor be silently
        # accepted as a new baseline. Each step gets its own failure report.
        errors = []
        with attempt(errors, '失効一覧の更新を確認できません'):
            self.append_revocations(errors)
        with attempt(errors, '切断を確認できません'):
            # Do not take a kill target from mutable state.json. Require the
            # dedicated local account, even if its file manifest is damaged.
            p = account(self.user)
            require(p and p.pw_uid >= 20000 and p.pw_dir == str(self.home)
                    and p.pw_gecos == 'penelope-grant-' + self.user
                    and all(other.pw_uid != p.pw_uid or other.pw_name == self.user
                            for other in pwd.getpwall()),
                    'cannot identify dedicated account')
            drain(self.user, p.pw_uid)
        with attempt(errors, '配布時との差異'):
            self.inspect()
            require(self.uid, 'not deployed')
        with attempt(errors, 'sshd'):
            self.verify(True)
        with attempt(errors, 'unit / timer'):
            report(self.req['Since'])
        require(not errors, '; '.join(errors))

    def notify_test(self):
        self.inspect()
        require(self.unit in self.old, 'notifications not deployed')
        run('systemctl', 'is-active', '--quiet', self.unit.name)
        result = subprocess.run(['/usr/bin/python3', '-I', self.notifier, 'test'],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        require(result.returncode == 0, 'Slack へのテスト送信に失敗しました')
        send('report', 'Slack のチャンネルで test を確認してください')

    def start_notifications(self):
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', self.unit.name)
        run('systemctl', 'restart', self.unit.name)
        run('systemctl', 'is-active', '--quiet', self.unit.name)

    def stop_notifications(self):
        run('systemctl', 'disable', '--now', self.unit.name)

    def desired(self):
        if self.req['Op'] == 'undeploy':
            require(self.uid, 'not deployed')
            require(not any(self.home.iterdir()), 'HOME is not empty')
            # Preserve the deny list across an uninstall/reinstall cycle.
            return None, {self.revoked: self.old[self.revoked]}
        uid = self.uid
        if not uid:
            users = pwd.getpwall()
            require(all(Path(p.pw_dir).resolve() != self.home for p in users), 'HOME collision')
            uid = available_uid()
        drop = f'Match User {self.user}\n' + ''.join(f'  {k} {v}\n' for k, v in self.settings.items())
        files = {
            self.ca: (''.join(k + '\n' for k in self.req['CAs'])).encode(),
            self.principals: (self.principal + '\n').encode(),
            self.drop: drop.encode(), self.revoked: self.old.get(self.revoked, b''),
        }
        if self.issuer:
            kube = self.req['Kube']
            settings = {k: kube[k] for k in ('namespace', 'server', 'port')}
            settings['permissions'] = [dict(agent=p['agent'], name=p['name']) for p in kube['permissions']]
            files[self.program] = self.req['Issuer'].encode()
            files[self.config] = json.dumps(settings, sort_keys=True, indent=2).encode()
            host = kube['server']
            if ':' in host:
                host = f'[{host}]'
            for path, user, credential in ((self.kubeconfig, 'issuer', self.credential),
                                           (self.relay_config, 'relay', self.relay_credential)):
                files[path] = json.dumps({
                    'apiVersion': 'v1', 'kind': 'Config',
                    'clusters': [{'name': 'api', 'cluster': {
                        'server': f"https://{host}:{kube['port']}",
                        'certificate-authority': '/etc/kubernetes/pki/ca.crt',
                    }}],
                    'users': [{'name': user, 'user': {'tokenFile': str(credential)}}],
                    'contexts': [{'name': 'delivery', 'context': {'cluster': 'api', 'user': user}}],
                    'current-context': 'delivery',
                }, indent=2).encode()
            return uid, files
        unit = f'''[Unit]
Description=SSH access notifications for {self.user}
After=systemd-journald.service

[Service]
Type=exec
ExecStart=/usr/bin/python3 -I {self.notifier}
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths={self.root}
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
'''
        return uid, {
            self.notifier: self.req['Notifier'].encode(), self.unit: unit.encode(),
            self.hook: self.old.get(self.hook),
            self.sudo: f'{self.user} ALL=(ALL:ALL) NOPASSWD: ALL\n'.encode(),
            **files,
        }

    def credentials(self):
        return ((self.credential, self.uid, 0o400), (self.relay_credential, 0, 0o600))

    def restore_credential(self, path, owner, mode, value):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, 'wb') as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
            os.fchown(f.fileno(), owner, -1)

    def change(self):
        self.inspect()
        uid, files = self.desired()
        need_hook = not self.issuer and uid and (self.hook not in self.old or self.req['Rotate'])
        plan = []
        remove = []
        if self.issuer and not uid:
            remove = [(p, owner, mode) for p, owner, mode in self.credentials() if p.exists()]
            for path, _, _ in remove:
                plan.append('- ' + str(path) + ' (非表示)')
        if uid != self.uid:
            action = '+' if uid else '- after terminating sessions:'
            plan.append(f'{action} {self.user} uid={uid or self.uid} HOME={self.home}')
        for path in self.modes:
            if path == self.hook:
                if need_hook or (not uid and path in self.old):
                    plan.append(('+ ' if uid else '- ') + str(path) + ' (非表示)')
                continue
            if path != self.state and self.old.get(path) != files.get(path):
                plan.append(str(path))
                if path == self.notifier or (self.issuer and path == self.program):
                    continue
                plan.extend('- ' + line for line in self.old.get(path, b'').decode().splitlines())
                plan.extend('+ ' + line for line in files.get(path, b'').decode().splitlines())
        send('plan', *(plan or ['no changes']))
        expect('apply')
        if need_hook:
            files[self.hook] = receive_webhook()
        # Recheck after the prompt, before creating or replacing anything.
        other = Node(self.req)
        other.inspect()
        require(self.old == other.old and self.uid == other.uid, 'changed during confirmation')
        if not self.uid:
            require(uid == available_uid(), 'UID changed during confirmation')
        with contextlib.ExitStack() as undo:
            undo.callback(run, 'systemctl', 'reload', 'ssh.service')
            for path in (BASE, self.root, self.home):
                if not path.exists():
                    path.mkdir(mode=0o755)
                    undo.callback(path.rmdir)
            # Restore the old service only after its files have been restored.
            if self.unit in self.old:
                undo.callback(self.start_notifications)
            else:
                undo.callback(run, 'systemctl', 'daemon-reload')
            if not uid:
                undo.callback(replace, self.ca, self.old[self.ca], self.modes[self.ca])
                replace(self.ca, b'', self.modes[self.ca])
                drain(self.user, self.uid)
                if self.unit in self.old:
                    self.stop_notifications()
                for path, owner, mode in remove:
                    undo.callback(self.restore_credential, path, owner, mode, path.read_bytes())
                    path.unlink()
                run('userdel', self.user)
                undo.callback(self.create, self.uid)
            files[self.state] = self.metadata(files, uid)
            # Publish new trust last. sshd reads this file at authentication
            # time; never let a new resident race a failed admin probe.
            publish = uid and self.old.get(self.ca) != files[self.ca]
            if publish:
                undo.callback(replace, self.ca, self.old.get(self.ca), self.modes[self.ca])
                if not self.uid:
                    replace(self.ca, b'', self.modes[self.ca])
            for path, mode in self.modes.items():
                if publish and path == self.ca:
                    continue
                if files.get(path) != self.old.get(path):
                    undo.callback(replace, path, self.old.get(path), mode)
                    replace(path, files.get(path), mode)
            if not self.uid:
                self.create(uid)
                undo.callback(run, 'userdel', self.user)
                self.check_user(uid)
            parsed = run('visudo', '-c')
            if uid and not self.issuer:
                require(str(self.sudo) + ':' in parsed, 'sudoers.d not included')
            self.verify(bool(uid))
            run('systemctl', 'reload', 'ssh.service')
            send('probe')
            expect('commit')
            if uid and not self.issuer:
                if self.unit not in self.old:
                    # Anchor before publishing trust, even if service startup
                    # or a reboot delays the first read of the journal.
                    last = run('journalctl', '-q', '-n1', '-o', 'json', '--output-fields=_PID')
                    initial = json.dumps({'cursor': json.loads(last)['__CURSOR']}).encode()
                    undo.callback(self.queue.unlink, missing_ok=True)
                    undo.callback(self.queue.with_suffix('.tmp').unlink, missing_ok=True)
                    replace(self.queue, initial, 0o600)
                    undo.callback(self.stop_notifications)
                self.start_notifications()
            if uid:
                if publish:
                    replace(self.ca, files[self.ca], self.modes[self.ca])
            else:
                run('systemctl', 'daemon-reload')
                if self.unit in self.old:
                    undo.callback(replace, self.queue, read(self.queue, 0o600), 0o600)
                    self.queue.unlink()
                    self.queue.with_suffix('.tmp').unlink(missing_ok=True)
                self.home.rmdir()
            undo.pop_all()


def main():
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', SYSTEMD_COLORS='0')
    os.umask(0o022)
    req = json.loads(sys.stdin.readline())
    # Lock a stable inode, not a file that is itself replaced or uninstalled.
    lock = os.open(SSH, os.O_DIRECTORY)
    deadline = time.monotonic() + 30
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            require(time.monotonic() < deadline, 'node lock timeout')
            time.sleep(0.1)
    node = Node(req)
    if req['Op'] in ('revoke', 'all'):
        node.revoke()
    elif req['Op'] == 'notify-test':
        node.notify_test()
    else:
        node.change()
    send('done')


try:
    main()
except Exception as err:
    send('error', str(err))
    sys.exit(1)
