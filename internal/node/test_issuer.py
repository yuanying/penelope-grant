import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
from threading import Lock
import unittest
from unittest.mock import patch

import issuer


COMMAND = 'issue iris repair 600 mac-1'
PAIRS = [('iris', 'repair')]
PAYLOAD = base64.urlsafe_b64encode(b'{"jti":"test-id"}').decode().rstrip('=')
TOKEN = 'header.' + PAYLOAD + '.signature'


class FakeAPI:
    def __init__(self):
        self.marker = None
        self.lock = Lock()

    def __call__(self, method, path, body=None):
        if path == 'secrets':
            with self.lock:
                if self.marker:
                    raise issuer.Conflict()
                body['metadata']['uid'] = 'first'
                self.marker = body
                return body
        if path == 'secrets/iris-repair':
            if method == 'DELETE':
                self.marker = None
            return self.marker
        if path == 'serviceaccounts/iris-repair/token':
            ref = body['spec']['boundObjectRef']
            if ref != dict(kind='Secret', apiVersion='v1', name='iris-repair', uid='first'):
                raise ValueError('unbound')
            return {'status': {'token': TOKEN, 'expirationTimestamp': '2030-01-01T00:00:00Z'}}
        raise ValueError(path)


class IssuerTest(unittest.TestCase):
    def test_login_only_accepts_complete_issue(self):
        for args in ([], ['show'], ['-c', 'show'], ['-c', 'revoke iris repair'],
                     ['-c', COMMAND, 'extra'], ['-c', COMMAND + '\n'], ['-c', COMMAND + ';id'],
                     ['-c', COMMAND.replace('600', '599')], ['-c', COMMAND.replace('600', '28801')],
                     ['-c', COMMAND.replace('iris', 'jade')]):
            with self.subTest(args=args), self.assertRaises(issuer.Denied):
                issuer.execute(args, PAIRS, FakeAPI(), admin=False)

    def test_only_one_parallel_issue_returns_a_token(self):
        api = FakeAPI()
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: issuer.execute(['-c', COMMAND], PAIRS, api, False), range(2)))
        self.assertEqual(sorted(code for code, _ in results), [0, 3])
        self.assertEqual(json.dumps(results).count(TOKEN), 1)
        self.assertIn('test-id', json.dumps(results))

    def test_replaced_marker_suppresses_even_a_successful_token_response(self):
        api = FakeAPI()

        def replaced(method, path, body=None):
            response = api(method, path, body)
            if path.endswith('/token'):
                api.marker['metadata']['uid'] = 'second'
            return response

        with self.assertRaises(issuer.Denied):
            issuer.execute(['-c', COMMAND], PAIRS, replaced, False)

    def test_reopened_during_wait_is_not_closed(self):
        api = FakeAPI()
        with patch('issuer.time.sleep', lambda _: issuer.execute(['-c', COMMAND], PAIRS, api, False)):
            code, marker = issuer.execute(['revoke', 'iris', 'repair'], PAIRS, api, True)
        self.assertEqual((code, marker['id']), (4, 'mac-1'))
        self.assertNotIn(TOKEN, json.dumps(marker))

    def test_null_get_is_not_proof_of_closure(self):
        with patch('issuer.ssl.SSLContext'), patch('issuer.CREDENTIAL'), \
                patch('issuer.http.client.HTTPSConnection') as connection, patch('issuer.time.sleep'):
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.read.side_effect = [b'{}', b'null']
            request = issuer.api(dict(namespace='lab', server='192.0.2.2', port=443))
            with self.assertRaises(issuer.Denied):
                issuer.execute(['revoke', 'iris', 'repair'], PAIRS, request, True)

    def test_api_error_cannot_disclose_credentials(self):
        out, err = io.StringIO(), io.StringIO()
        with patch('issuer.run', side_effect=ValueError(TOKEN)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertNotEqual(issuer.main(), 0)
        self.assertNotIn(TOKEN, out.getvalue() + err.getvalue())
