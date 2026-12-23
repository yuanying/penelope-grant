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


def processes(user, uid, sockets, kill):
    # Include the privileged monitor and the no-channel case (no logind
    # session). Do not trust a process title alone when sending a signal.
    title = re.compile(rb'^sshd(?:-session|-auth)?: ' + user.encode() + rb'(?:@| |\x00)')
    found = False
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            with contextlib.ExitStack() as stack:
                fd = os.pidfd_open(int(proc.name))
                stack.callback(os.close, fd)
                status = (proc / 'status').read_bytes()
                if b'\nState:\tZ' in status:
                    continue
                ids = re.search(rb'^Uid:\s+(.+)$', status, re.M)[1].split()
                owner = str(uid).encode() in ids or int((proc / 'loginuid').read_text()) == uid
                if not owner:
                    if not title.match((proc / 'cmdline').read_bytes()):
                        continue
                    exe = os.readlink(proc / 'exe').removesuffix(' (deleted)')
                    if exe not in ('/usr/sbin/sshd', '/usr/lib/openssh/sshd-session',
                                   '/usr/lib/openssh/sshd-auth'):
                        continue
                found = True
                for link in (proc / 'fd').iterdir():
                    try:
                        match = re.fullmatch(r'socket:\[(\d+)\]', os.readlink(link))
                    except FileNotFoundError:
                        continue
                    if match:
                        sockets.add(match[1])
                if kill:
                    # A standalone system service running as this UID is for
                    # the operator to review, not a login session to kill.
                    # Keep counting it: we cannot certify a clean shutdown.
                    groups = (proc / 'cgroup').read_text()
                    service = re.search(r'/system\.slice/([^/\n]+\.service)(?:/|$)', groups, re.M)
                    if not service or service[1] in ('ssh.service', 'sshd.service'):
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
        except (ProcessLookupError, FileNotFoundError):
            # Vanishing processes are normal; a missing /proc facility isn't.
            if proc.exists() and (proc / 'status').exists():
                require((proc / 'loginuid').exists(), 'loginuid unavailable')
                found = True
    return found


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
    raise RuntimeError('session, process or TCP connection remains')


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
        self.modes = {self.ca: 0o644, self.principals: 0o644, self.sudo: 0o440,
                      self.drop: 0o644, self.revoked: 0o644, self.state: 0o600}
        self.settings = {
            'AuthenticationMethods': 'publickey', 'AuthorizedKeysFile': 'none',
            'AuthorizedKeysCommand': 'none', 'AuthorizedPrincipalsCommand': 'none',
            'TrustedUserCAKeys': str(self.ca), 'AuthorizedPrincipalsFile': str(self.principals),
            'RevokedKeys': str(self.revoked), 'DisableForwarding': 'yes',
            'PermitTunnel': 'no', 'PermitUserRC': 'no',
        }
        self.old = {}
        self.uid = None
        self.inspect()

    def inspect(self):
        for d in (SSH, DROP, SUDO, self.home.parent):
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
            for path, mode in self.modes.items():
                if path == self.state or (not self.uid and path != self.revoked):
                    continue
                content = read(path, mode)
                require(hashlib.sha256(content).hexdigest() == meta['files'][str(path)],
                        f'changed outside deploy: {path}')
                self.old[path] = content
            if self.uid:
                require(directory(self.home) == meta['home'], 'HOME has changed')
                self.check_user(self.uid)
        for path in self.modes:
            if path not in self.old:
                require(not os.path.lexists(path), f'unmanaged file: {path}')
        if not self.uid:
            require(not account(self.user) and not os.path.lexists(self.home),
                    'unmanaged account or HOME')

    def check_user(self, uid):
        p = account(self.user)
        require(p and p.pw_uid == uid and uid >= 20000 and p.pw_dir == str(self.home)
                and p.pw_gecos == 'penelope-grant-' + self.user
                and p.pw_shell == '/bin/bash', 'account changed')
        require(all(other.pw_name == self.user or
                    (other.pw_uid != uid and Path(other.pw_dir).resolve() != self.home)
                    for other in pwd.getpwall()), 'UID/HOME collision')

    def create(self, uid):
        run('useradd', '-M', '-N', '-g', 'nogroup', '-u', str(uid), '-d', str(self.home),
            '-s', '/bin/bash', '-c', 'penelope-grant-' + self.user,
            '-K', 'SUB_UID_COUNT=0', '-K', 'SUB_GID_COUNT=0', self.user)

    def metadata(self, files, uid):
        hashes = {str(p): hashlib.sha256(data).hexdigest() for p, data in files.items()
                  if p != self.state}
        return json.dumps(dict(principal=self.principal, uid=uid, files=hashes,
                               home=directory(self.home) if uid else None), sort_keys=True).encode()

    def verify(self, active):
        run('sshd', '-t')
        users = {p.pw_name for p in pwd.getpwall()} | {self.user, self.req['Admin'], 'root'}
        for user in sorted(users):
            opts = run('sshd', '-T', '-C', f"user={user},host=x,addr={self.req['Source']}")
            effective = dict(line.split(' ', 1) for line in opts.splitlines() if ' ' in line)
            if active and user == self.user:
                for key, want in (self.settings | {'UsePAM': 'yes', 'PubkeyAuthentication': 'yes'}).items():
                    require(effective.get(key.lower()) == want, f'{key} not effective for {user}')
            else:
                ca = effective.get('trustedusercakeys')
                # Other managed residents have separate principals and files.
                require(ca == 'none' or (user != self.user and user not in ('root', self.req['Admin'])
                        and ca == str(BASE / user / 'ca.pub') and (BASE / user / 'state.json').is_file()),
                        f'unexpected CA trust: {user}')
                require(str(self.root) + '/' not in opts, f'leaked settings: {user}')

    def revoke(self):
        require(self.uid, 'not deployed')
        if self.req['Op'] == 'all':
            # The node may still trust a CA missing from this Mac's checkout.
            keys = self.old[self.ca].decode().splitlines() + self.req['CAs']
        else:
            keys = [self.req['Key']]
        current = self.old[self.revoked]
        for key in keys:
            require(key and '\n' not in key, 'invalid key')
            if key.encode() not in current.splitlines():
                current += key.encode() + b'\n'
        updated = self.old | {self.revoked: current}
        replace(self.revoked, current, self.modes[self.revoked])
        replace(self.state, self.metadata(updated, self.uid), self.modes[self.state])
        # Never roll back a revocation, even if subsequent verification fails.
        try:
            drain(self.user, self.uid)
            self.verify(True)
        finally:
            report(self.req['Since'])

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
            used = {p.pw_uid for p in users}
            uid = next(i for i in range(20000, 60000) if i not in used)
        drop = f'Match User {self.user}\n' + ''.join(f'  {k} {v}\n' for k, v in self.settings.items())
        return uid, {
            self.ca: (''.join(k + '\n' for k in self.req['CAs'])).encode(),
            self.principals: (self.principal + '\n').encode(),
            self.sudo: f'{self.user} ALL=(ALL:ALL) NOPASSWD: ALL\n'.encode(),
            self.drop: drop.encode(), self.revoked: self.old.get(self.revoked, b''),
        }

    def change(self):
        uid, files = self.desired()
        plan = []
        if uid != self.uid:
            action = '+' if uid else '- after terminating sessions:'
            plan.append(f'{action} {self.user} uid={uid or self.uid} HOME={self.home}')
        for path in self.modes:
            if path != self.state and self.old.get(path) != files.get(path):
                plan.append(str(path))
                plan.extend('- ' + line for line in self.old.get(path, b'').decode().splitlines())
                plan.extend('+ ' + line for line in files.get(path, b'').decode().splitlines())
        send('plan', *(plan or ['no changes']))
        expect('apply')
        # Recheck after the prompt, before creating or replacing anything.
        other = Node(self.req)
        require(self.old == other.old and self.uid == other.uid, 'changed during confirmation')
        with contextlib.ExitStack() as undo:
            undo.callback(run, 'systemctl', 'reload', 'ssh.service')
            for path in (BASE, self.root, self.home):
                if not path.exists():
                    path.mkdir(mode=0o755)
                    undo.callback(path.rmdir)
            if not uid:
                undo.callback(replace, self.ca, self.old[self.ca], self.modes[self.ca])
                replace(self.ca, b'', self.modes[self.ca])
                drain(self.user, self.uid)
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
            if uid:
                require(str(self.sudo) + ':' in parsed, 'sudoers.d not included')
            self.verify(bool(uid))
            run('systemctl', 'reload', 'ssh.service')
            send('probe')
            expect('commit')
            if publish:
                replace(self.ca, files[self.ca], self.modes[self.ca])
            if not uid:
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
    else:
        node.change()
    send('done')


try:
    main()
except Exception as err:
    send('error', str(err))
    sys.exit(1)
