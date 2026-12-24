from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from notify import Outbox


class NotificationTests(unittest.TestCase):
    def test_overflow_and_retry_survive_restart_in_order(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'queue'
            queue = Outbox(path, limit=2)
            for message in ('first', 'second', 'third'):
                queue.append(message)
            queue.save()
            queue = Outbox(path, limit=2)
            self.assertEqual('dropped=1\nsecond', queue.next_message())
            # No acknowledgement when delivery fails.
            queue = Outbox(path, limit=2)
            self.assertEqual('dropped=1\nsecond', queue.next_message())
            queue.ack()
            self.assertEqual('third', Outbox(path, limit=2).next_message())

    def test_unrecognized_success_reports_login_and_end_without_raw_message(self):
        with TemporaryDirectory() as directory:
            queue = Outbox(Path(directory) / 'queue')
            queue.accept('operator', dict(__CURSOR='c2', _BOOT_ID='boot', _PID='42',
                         __REALTIME_TIMESTAMP='1000000',
                         MESSAGE='Accepted password for operator unexpected <!channel>'))
            queue.reap('newboot')
            for event in ('login', 'end'):
                message = queue.next_message()
                self.assertIsNotNone(message)
                self.assertTrue(message.startswith(event + ' '))
                self.assertIn('unparsed', message)
                self.assertIn('journal', message)
                self.assertNotIn('<!channel>', message)
                queue.ack()

    def test_login_and_end_keep_certificate_details_with_optional_ca(self):
        # OpenSSH 9.6 and 10.x both log (serial N) CA TYPE FINGERPRINT.
        for suffix, expected in (
                ('CA ED25519 SHA256:def', ' ca=ED25519 SHA256:def'),
                ('CA ECDSA-SK SHA256:a+/b', ' ca=ECDSA-SK SHA256:a+/b'),
                ('CA unknown <!channel>', '')):
            with self.subTest(suffix=suffix), TemporaryDirectory() as directory:
                queue = Outbox(Path(directory) / 'queue')
                queue.accept('operator', dict(__CURSOR='c1', _BOOT_ID='boot', _PID='42',
                             __REALTIME_TIMESTAMP='1000000', MESSAGE=(
                                 'Accepted publickey for operator from 192.0.2.1 port 22 ssh2: '
                                 'ED25519-CERT SHA256:abc ID iris/req-7 (serial 0) ' + suffix)))
                queue.reap('newboot')
                for event in ('login', 'end'):
                    message = queue.next_message()
                    self.assertTrue(message.startswith(event + ' '))
                    self.assertTrue(message.endswith('id=iris/req-7 SHA256:abc' + expected), message)
                    queue.ack()

    def test_resume_does_not_repeat_login_or_lose_end(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'queue'
            queue = Outbox(path)
            entry = dict(__CURSOR='c1', _BOOT_ID='boot', _PID='42',
                         __REALTIME_TIMESTAMP='1000000', MESSAGE=(
                             'Accepted publickey for operator from 192.0.2.1 port 22 ssh2: '
                             'ED25519-CERT SHA256:abc ID iris/req-7 (serial 0) CA ED25519 SHA256:def'))
            queue.accept('operator', entry)
            queue.save()
            queue = Outbox(path)
            queue.accept('operator', entry)
            queue.reap('newboot')
            self.assertIn('login 1970-01-01T00:00:01', queue.next_message())
            queue.ack()
            self.assertIn('end ', queue.next_message())
            queue.ack()
            self.assertIsNone(queue.next_message())
