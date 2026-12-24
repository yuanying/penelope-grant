#!/usr/bin/python3 -I
"""Restricted login shell. Never evaluate the command or print an exception."""
import signal
import sys
import time

LOGIN = sys.argv[1:2] == ['-c']
if __name__ == '__main__' and LOGIN:
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(20)

import base64
import datetime
import fcntl
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import ssl

ROOT = Path('/etc/ssh/penelope-grant/penelope-issuer')
CREDENTIAL = ROOT / 'credential'
ID = r'[a-z0-9-]{1,40}'
ISSUE = re.compile(r'issue ([a-z0-9-]{1,63}) ([a-z0-9-]{1,40}) ([1-9][0-9]{2,4}) (' + ID + ')')


class Denied(Exception):
    pass


class Conflict(Exception):
    pass


def check(condition):
    if not condition:
        raise Denied()


def api(settings):
    # No proxy, redirects, discovery, retries, ambient TLS roots or key logging.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations('/etc/kubernetes/pki/ca.crt')
    headers = {'Authorization': 'Bearer ' + CREDENTIAL.read_text(), 'Content-Type': 'application/json'}
    prefix = '/api/v1/namespaces/' + settings['namespace'] + '/'

    def request(method, path, body=None):
        # Socket timeouts alone don't bound a slow response. Restore the
        # remaining login budget, not another 20 seconds, between calls.
        remaining = signal.getitimer(signal.ITIMER_REAL)[0]
        started = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, min(5, remaining or 5))
        conn = http.client.HTTPSConnection(settings['server'], settings['port'], context=tls, timeout=5)
        try:
            conn.request(method, prefix + path, json.dumps(body) if body else None, headers)
            response = conn.getresponse()
            data = json.loads(response.read(1 << 20))
            if response.status == 409 and path == 'secrets' and data.get('reason') == 'AlreadyExists':
                raise Conflict()
            if response.status == 404 and method in ('GET', 'DELETE'):
                check(data['reason'] == 'NotFound' and data['details']['kind'] == 'secrets'
                      and data['details']['name'] == path.split('/')[1])
                return None
            check(response.status in (200, 201, 202) and isinstance(data, dict))
            return data
        finally:
            conn.close()
            if remaining:
                remaining -= time.monotonic() - started
                check(remaining > 0)
            signal.setitimer(signal.ITIMER_REAL, remaining)
    return request


def timestamp(value):
    datetime.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    return value


def marker(request, agent, permission):
    secret = request('GET', f'secrets/{agent}-{permission}')
    if secret is None:
        return None
    annotations = secret['metadata']['annotations']
    identity = annotations['penelope-grant/id']
    check(re.fullmatch(ID, identity))
    return dict(agent=agent, permission=permission, id=identity,
                expires=timestamp(annotations['penelope-grant/expires']))


def issue(request, agent, permission, seconds, identity):
    name = agent + '-' + permission
    expires = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + seconds))
    annotations = {'penelope-grant/id': identity, 'penelope-grant/expires': expires}
    try:
        created = request('POST', 'secrets', dict(apiVersion='v1', kind='Secret', type='Opaque',
                                                metadata=dict(name=name, annotations=annotations)))
    except Conflict:
        return 3, None
    uid = created['metadata']['uid']
    check(uid and created['metadata']['name'] == name)
    ref = dict(apiVersion='v1', kind='Secret', name=name, uid=uid)
    result = request('POST', f'serviceaccounts/{name}/token', {
        'apiVersion': 'authentication.k8s.io/v1', 'kind': 'TokenRequest',
        'spec': dict(expirationSeconds=seconds, boundObjectRef=ref)})['status']
    current = request('GET', 'secrets/' + name)['metadata']
    check(current['uid'] == uid and not current.get('deletionTimestamp'))
    # Only extract the audit identifier from the TLS-authenticated response.
    _, payload, _ = result['token'].split('.')
    jti = json.loads(base64.urlsafe_b64decode(payload + '==='))['jti']
    check(re.fullmatch(r'[a-zA-Z0-9-]{1,128}', jti))
    return 0, dict(token=result['token'], expires=timestamp(result['expirationTimestamp']), token_id=jti)


def execute(args, pairs, request, admin):
    if len(args) == 2 and args[0] == '-c':
        match = ISSUE.fullmatch(args[1])
        check(match)
        agent, permission, seconds, identity = match.groups()
        check((agent, permission) in pairs and 600 <= int(seconds) <= 28800)
        return issue(request, agent, permission, int(seconds), identity)
    check(admin)
    if args == ['show']:
        return 0, [m for pair in pairs if (m := marker(request, *pair)) is not None]
    check(len(args) == 3 and args[0] == 'revoke' and tuple(args[1:]) in pairs)
    request('DELETE', 'secrets/' + '-'.join(args[1:]))
    time.sleep(30)
    opened = marker(request, *args[1:])
    return (4, opened) if opened else (0, {'closed': True})


def install(relay):
    # Provision on the control plane only. Never stage the issuer credential.
    value = sys.stdin.buffer.read(16385)
    check(len(value) <= 16384 and re.fullmatch(rb'[\w-]+\.[\w-]+\.[\w-]+\n?', value))
    lock = os.open('/etc/ssh', os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        uid = pwd.getpwnam('penelope-issuer').pw_uid
        check(uid and uid == json.loads((ROOT / 'state.json').read_bytes())['uid'])
        path = ROOT / 'relay-credential' if relay else CREDENTIAL
        path.unlink(missing_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if relay else 0o400)
        with os.fdopen(fd, 'wb') as f:
            f.write(value.rstrip())
            f.flush()
            os.fsync(f.fileno())
            os.fchown(f.fileno(), 0 if relay else uid, -1)
    finally:
        os.close(lock)
    return 0, None


def run():
    admin = os.geteuid() == 0
    if admin and sys.argv[1:] in (['install'], ['install-relay']):
        return install(sys.argv[1] == 'install-relay')
    settings = json.loads((ROOT / 'kube.json').read_bytes())
    pairs = [(p['agent'], p['name']) for p in settings['permissions']]
    client = None

    def request(*args):
        nonlocal client
        if client is None:
            client = api(settings)
        return client(*args)

    return execute(sys.argv[1:], pairs, request, admin)


def main():
    try:
        code, output = run()
        if output is not None:
            print(json.dumps(output), flush=True)
        return code
    except Denied:
        return 2
    except Exception:
        return 1


if __name__ == '__main__':
    sys.exit(main())
