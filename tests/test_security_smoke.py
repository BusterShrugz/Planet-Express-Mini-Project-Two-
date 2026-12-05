"""Security acceptance tests requiring only requirements.txt and unittest.

Run from the repository root:
    python -m unittest discover -s tests -p test_security_smoke.py -v
"""
import re
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import Mock, patch
from werkzeug.datastructures import MultiDict
from bank.app import create_app
from bank.db import connect, initialize, PASSWORDS
from bank.security import COOKIE, DUMMY_HASH, token_hash
from bank.server import SecureDemoServer, SecureRequestHandler
from bank.tls import ensure_tls

BASE = 'https://localhost:8443'
DEMO_PASSWORDS = {'user1': 'DemoUser1!2026', 'user2': 'DemoUser2!2026', 'admin': 'DemoAdmin!2026'}


class SecurityAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='planet-security-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = create_app({'TESTING': True, 'DATABASE': str(self.root / 'bank.sqlite3')})
        self.client = self.app.test_client()

    def sql(self, statement, parameters=()):
        db = connect(self.app.config['DATABASE'])
        try:
            return db.execute(statement, parameters).fetchall()
        finally:
            db.close()

    def get(self, path, client=None):
        return (client or self.client).get(path, base_url=BASE)

    def post(self, path, client=None, **data):
        return (client or self.client).post(path, base_url=BASE, data=data)

    def csrf(self, response):
        found = re.search(r'name="csrf_token" value="([A-Za-z0-9_-]{43})"', response.get_data(as_text=True))
        self.assertIsNotNone(found)
        return found.group(1)

    def raw_cookie(self, client=None):
        return (client or self.client).get_cookie(COOKIE, domain='localhost').value

    def login(self, user='user1', client=None):
        client = client or self.client
        token = self.csrf(self.get('/login', client))
        response = self.post('/login', client, username=user, password=DEMO_PASSWORDS[user], csrf_token=token)
        self.assertEqual(response.status_code, 303)
        return self.csrf(self.get('/admin' if user == 'admin' else '/dashboard', client))

    def replay(self, raw):
        client = self.app.test_client()
        client.set_cookie(COOKIE, raw, domain='localhost', secure=True)
        return client

    def test_sr1_every_password_is_argon2id(self):
        rows = self.sql('SELECT username,password_hash FROM users')
        self.assertEqual(len(rows), 3)
        for row in rows:
            with self.subTest(user=row['username']):
                self.assertTrue(row['password_hash'].startswith('$argon2id$'))
                self.assertNotIn(row['password_hash'], DEMO_PASSWORDS.values())
                self.assertTrue(PASSWORDS.verify(row['password_hash'], DEMO_PASSWORDS[row['username']]))

    def test_qas1_unknown_username_uses_dummy_hash(self):
        import bank.security as security
        token = self.csrf(self.get('/login'))
        hasher = Mock(wraps=security.PASSWORDS)
        with patch('bank.security.PASSWORDS', hasher):
            response = self.post('/login', username='unknown-user', password='wrong', csrf_token=token)
        self.assertEqual(response.status_code, 401)
        self.assertIn(b'Invalid username or password.', response.data)
        hasher.verify.assert_called_once_with(DUMMY_HASH, 'wrong')

    def test_sr2_rolling_window_and_no_verification_while_blocked(self):
        clock = [1000]
        with patch('bank.security.now', side_effect=lambda: clock[0]), patch('bank.app.now', side_effect=lambda: clock[0]):
            token = self.csrf(self.get('/login'))
            for stamp in (1000, 1296, 1297, 1298, 1299):
                clock[0] = stamp
                self.assertEqual(self.post('/login', username='user1', password='wrong', csrf_token=token).status_code, 401)
            clock[0] = 1300
            self.assertEqual(self.post('/login', username='user1', password='wrong', csrf_token=token).status_code, 401)
            clock[0] = 1301
            with patch('bank.app.verify_credentials', side_effect=AssertionError('Credential verifier ran while limited')):
                self.assertEqual(self.post('/login', username='user1', password=DEMO_PASSWORDS['user1'], csrf_token=token).status_code, 429)
            clock[0] = 1596
            # Individual failures expire; the bucket must become available again.
            self.assertEqual(self.post('/login', username='user1', password=DEMO_PASSWORDS['user1'], csrf_token=token).status_code, 303)

    def test_sr2_limits_are_per_ip_and_success_does_not_reset_them(self):
        token = self.csrf(self.get('/login'))
        for _ in range(4):
            self.assertEqual(self.post('/login', username='user1', password='wrong', csrf_token=token).status_code, 401)
        self.assertEqual(self.post('/login', username='user1', password=DEMO_PASSWORDS['user1'], csrf_token=token).status_code, 303)
        token = self.csrf(self.get('/dashboard'))
        self.assertEqual(self.post('/logout', csrf_token=token).status_code, 303)
        token = self.csrf(self.get('/login'))
        self.assertEqual(self.post('/login', username='user1', password='wrong', csrf_token=token).status_code, 401)
        self.assertEqual(self.post('/login', username='user1', password=DEMO_PASSWORDS['user1'], csrf_token=token).status_code, 429)
        other = self.app.test_client()
        overrides = {'REMOTE_ADDR': '192.0.2.2'}
        token = self.csrf(other.get('/login', base_url=BASE, environ_overrides=overrides))
        self.assertEqual(other.post('/login', base_url=BASE, environ_overrides=overrides,
                         data={'username': 'user2', 'password': DEMO_PASSWORDS['user2'], 'csrf_token': token}).status_code, 303)

    def test_sr3_session_rotation_hash_storage_and_cookie_flags(self):
        form = self.get('/login')
        old = self.raw_cookie()
        header = form.headers['Set-Cookie']
        for flag in ('Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/'):
            self.assertIn(flag, header)
        self.assertNotIn('Domain=', header)
        self.login()
        new = self.raw_cookie()
        self.assertNotEqual(old, new)
        self.assertEqual(len(new), 43)
        self.assertFalse(self.sql('SELECT * FROM sessions WHERE token_hash=?', (token_hash(old),)))
        row = self.sql('SELECT * FROM sessions WHERE token_hash=?', (token_hash(new),))[0]
        self.assertNotIn(new, tuple(row))
        self.assertEqual(self.get('/dashboard', self.replay(old)).status_code, 401)

    def test_sr3_logout_replay(self):
        token = self.login()
        raw = self.raw_cookie()
        self.assertEqual(self.post('/logout', csrf_token=token).status_code, 303)
        self.assertIsNone(self.client.get_cookie(COOKIE, domain='localhost'))
        self.assertEqual(self.get('/dashboard', self.replay(raw)).status_code, 401)

    def test_sr3_exact_idle_timeout(self):
        clock = [1000]
        with patch('bank.security.now', side_effect=lambda: clock[0]), patch('bank.app.now', side_effect=lambda: clock[0]):
            self.login()
            raw = self.raw_cookie()
            clock[0] = 1899
            self.assertEqual(self.get('/dashboard').status_code, 200)
            self.sql('UPDATE sessions SET last_activity=1000 WHERE token_hash=?', (token_hash(raw),))
            clock[0] = 1900
            self.assertEqual(self.get('/dashboard').status_code, 401)
            self.assertIsNone(self.client.get_cookie(COOKIE, domain='localhost'))

    def test_sr3_exact_absolute_timeout_despite_activity(self):
        clock = [1000]
        with patch('bank.security.now', side_effect=lambda: clock[0]), patch('bank.app.now', side_effect=lambda: clock[0]):
            self.login()
            raw = self.raw_cookie()
            clock[0] = 29799
            self.sql('UPDATE sessions SET last_activity=? WHERE token_hash=?', (clock[0], token_hash(raw)))
            self.assertEqual(self.get('/dashboard').status_code, 200)
            clock[0] = 29800
            self.assertEqual(self.get('/dashboard').status_code, 401)

    def test_sr3_admin_revocation_and_disable(self):
        self.login()
        raw = self.raw_cookie()
        admin = self.app.test_client()
        token = self.login('admin', admin)
        self.assertEqual(self.post('/admin/users/1/revoke', admin, csrf_token=token).status_code, 303)
        self.assertEqual(self.get('/dashboard', self.replay(raw)).status_code, 401)
        self.login()
        raw = self.raw_cookie()
        self.assertEqual(self.post('/admin/users/1/status', admin, action='disable', csrf_token=token).status_code, 303)
        self.assertEqual(self.get('/dashboard', self.replay(raw)).status_code, 401)
        token = self.csrf(self.get('/login'))
        self.assertEqual(self.post('/login', username='user1', password=DEMO_PASSWORDS['user1'], csrf_token=token).status_code, 401)

    def test_sr4_unauthenticated_requests_and_documented_csrf_priority(self):
        for path in ('/dashboard', '/accounts/1', '/transfer', '/admin', '/admin/audit'):
            with self.subTest(path=path):
                self.assertEqual(self.get(path).status_code, 401)
        token = self.csrf(self.get('/login'))
        for path in ('/logout', '/transfer', '/admin/users/1/revoke'):
            with self.subTest(path=path):
                self.assertEqual(self.post(path).status_code, 403)
                self.assertEqual(self.post(path, csrf_token=token).status_code, 401)

    def test_sr5_all_admin_operations_deny_standard_users(self):
        token = self.login()
        for path in ('/admin', '/admin/audit'):
            self.assertEqual(self.get(path).status_code, 403)
        for path in ('/admin/accounts/1/freeze', '/admin/users/1/status', '/admin/users/1/revoke',
                     '/admin/accounts/0/freeze', '/admin/accounts/9223372036854775808/freeze'):
            with self.subTest(path=path):
                self.assertEqual(self.post(path, csrf_token=token, action='disable').status_code, 403)
        self.assertEqual(self.sql('SELECT active FROM users WHERE id=1')[0][0], 1)
        self.assertEqual(self.sql('SELECT frozen FROM accounts WHERE id=1')[0][0], 0)

    def test_sr6_foreign_accounts_denied_before_financial_reads(self):
        token = self.login()
        self.assertEqual(self.get('/accounts/3').status_code, 404)
        before = [tuple(row) for row in self.sql('SELECT * FROM accounts ORDER BY id')]
        queries = []
        def traced(path):
            db = connect(path)
            db.set_trace_callback(queries.append)
            return db
        with patch('bank.app.connect', side_effect=traced):
            for source, destination, amount in (('1', '3', '10'), ('3', '1', '10'), ('3', '3', '10'), ('1', '3', 'bad')):
                with self.subTest(source=source, destination=destination, amount=amount):
                    self.assertEqual(self.post('/transfer', source_id=source, destination_id=destination,
                                               amount=amount, csrf_token=token).status_code, 404)
        self.assertFalse(any('SELECT * FROM accounts' in q or 'SELECT balance_cents' in q for q in queries))
        self.assertEqual([tuple(row) for row in self.sql('SELECT * FROM accounts ORDER BY id')], before)
        self.assertFalse(self.sql('SELECT * FROM transfers'))
        other = self.app.test_client()
        self.login('user2', other)
        self.assertEqual(self.get('/accounts/1', other).status_code, 404)
        self.assertEqual(self.get('/accounts/3', other).status_code, 200)

    def test_authorized_transfer_still_works(self):
        token = self.login()
        self.assertEqual(self.post('/transfer', source_id='1', destination_id='2', amount='10.25', csrf_token=token).status_code, 303)
        self.assertEqual([row[0] for row in self.sql('SELECT balance_cents FROM accounts WHERE owner_id=1 ORDER BY id')], [123975, 351025])
        self.assertEqual(len(self.sql('SELECT * FROM transfers')), 1)

    def test_sr7_csrf_variants_and_global_enforcement(self):
        token = self.login()
        other = self.app.test_client()
        foreign = self.csrf(self.get('/login', other))
        for invalid in ('', 'wrong', 'é'*43, 'x'*20000, foreign):
            with self.subTest(invalid_length=len(invalid)):
                self.assertEqual(self.post('/logout', csrf_token=invalid).status_code, 403)
        self.assertEqual(self.client.post('/logout', base_url=BASE,
                         data=MultiDict([('csrf_token', token), ('csrf_token', token)])).status_code, 403)
        for method, path in (('POST', '/static/style.css'), ('DELETE', '/static/style.css'), ('PUT', '/unknown'), ('TRACE', '/')):
            with self.subTest(method=method, path=path):
                self.assertEqual(self.client.open(path, method=method, base_url=BASE).status_code, 403)
        self.assertEqual(self.get('/dashboard').status_code, 200)

    def test_sr7_bad_csrf_does_not_extend_session(self):
        clock = [1000]
        with patch('bank.security.now', side_effect=lambda: clock[0]), patch('bank.app.now', side_effect=lambda: clock[0]):
            self.login()
            raw = self.raw_cookie()
            clock[0] = 1100
            self.assertEqual(self.post('/logout').status_code, 403)
            self.assertEqual(self.sql('SELECT last_activity FROM sessions WHERE token_hash=?', (token_hash(raw),))[0][0], 1000)

    def test_sr8_insecure_wsgi_requests_are_rejected(self):
        for method in ('GET', 'POST', 'HEAD', 'OPTIONS', 'DELETE'):
            self.assertEqual(self.client.open('/admin', base_url='http://localhost:8443', method=method).status_code, 400)

    def test_qas_denials_are_audited_without_secrets(self):
        self.assertEqual(self.get('/dashboard').status_code, 401)
        token = self.login()
        raw = self.raw_cookie()
        self.get('/admin')
        self.get('/accounts/3')
        self.post('/logout')
        rows = self.sql('SELECT event,details FROM audit_events')
        self.assertTrue({'authentication_required', 'role_denied', 'resource_denied', 'csrf_rejected'} <= {row['event'] for row in rows})
        details = repr([tuple(row) for row in rows])
        for secret in (raw, token, DEMO_PASSWORDS['user1']):
            self.assertNotIn(secret, details)

    def test_existing_limiter_migrates_once_without_data_loss(self):
        import time
        self.sql('CREATE TABLE login_limits(bucket TEXT PRIMARY KEY, failures INTEGER, window_start INTEGER)')
        self.sql('INSERT INTO login_limits VALUES(?,?,?)', ('live', 5, int(time.time())-10))
        self.sql('INSERT INTO login_limits VALUES(?,?,?)', ('expired', 5, 0))
        initialize(self.app.config['DATABASE'])
        initialize(self.app.config['DATABASE'])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM login_failures WHERE bucket='live'")[0][0], 5)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM login_failures WHERE bucket='expired'")[0][0], 0)
        self.assertEqual(len(self.sql('SELECT * FROM users')), 3)
        self.assertEqual(len(self.sql('SELECT * FROM accounts')), 4)


class NativeTransportTests(unittest.TestCase):
    """Connected socket pairs test TLS and HTTP rejection without reserving a port."""
    def test_native_transport_rejects_plaintext_and_serves_tls(self):
        with tempfile.TemporaryDirectory(prefix='planet-tls-') as directory:
            cert, key = ensure_tls(directory)
            server = SecureDemoServer(('127.0.0.1', 0), SecureRequestHandler, bind_and_activate=False)
            self.addCleanup(server.server_close)
            server.server_name = 'localhost'
            server.server_port = 8443
            server.setup_environ()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            server.tls_context = context
            calls = []
            def app(environ, start_response):
                calls.append(environ['wsgi.url_scheme'])
                start_response('200 OK', [('Content-Length', '2')])
                return [b'ok']
            server.set_app(app)
            def exchange(method, use_tls=False):
                client, peer = socket.socketpair()
                client.settimeout(5)
                failures = []
                def handle():
                    try:
                        server.finish_request(peer, ('127.0.0.1', 9999))
                    except Exception as error:
                        failures.append(error)
                    finally:
                        peer.close()
                worker = Thread(target=handle, daemon=True)
                worker.start()
                if use_tls:
                    client_context = ssl.create_default_context(cafile=cert)
                    client = client_context.wrap_socket(client, server_hostname='localhost')
                try:
                    client.sendall((method+' / HTTP/1.1\r\nHost: localhost\r\n\r\n').encode())
                    response = b''
                    while True:
                        chunk = client.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                finally:
                    client.close()
                    worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
                self.assertFalse(failures, failures)
                return response
            for method in ('GET', 'HEAD', 'POST', 'OPTIONS', 'DELETE'):
                with self.subTest(method=method):
                    self.assertTrue(exchange(method).startswith(b'HTTP/1.1 400 Bad Request'))
            self.assertEqual(calls, [])
            response = exchange('GET', use_tls=True)
            self.assertIn(b'200 OK', response)
            self.assertTrue(response.endswith(b'ok'))
            self.assertEqual(calls, ['https'])


if __name__ == '__main__':
    unittest.main()
