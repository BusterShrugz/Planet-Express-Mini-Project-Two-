"""Real sockets verify transport behavior that Flask's test client cannot."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import socket
import ssl
from threading import Thread
from bank.app import create_app
from bank.server import create_server
from bank.tls import ensure_tls


@contextmanager
def running(app, cert, key):
    server = create_server(app, cert, key, port=0)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_real_http_400_without_wsgi_handler(tmp_path):
    calls = []
    def app(environ, start_response):
        calls.append(environ)
        start_response('200 OK', [('Content-Type', 'text/plain')])
        return [b'handler ran']
    cert, key = ensure_tls(tmp_path / 'tls')
    with running(app, cert, key) as port:
        for method in ('GET', 'HEAD', 'POST', 'OPTIONS', 'DELETE'):
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                connection.request(method, '/admin')
                assert connection.getresponse().status == 400
            finally:
                connection.close()
    assert calls == []


def test_real_https_and_plaintext_share_port(tmp_path):
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'bank.sqlite3')})
    cert, key = ensure_tls(tmp_path / 'tls')
    with running(app, cert, key) as port:
        def https_status(path):
            context = ssl.create_default_context(cafile=cert)
            connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=5)
            try:
                connection.request('GET', path)
                response = connection.getresponse()
                response.read()
                return response.status
            finally:
                connection.close()
        # An idle TCP peer must not block HTTPS handshakes on other connections.
        with socket.create_connection(('127.0.0.1', port), timeout=5):
            with ThreadPoolExecutor(max_workers=2) as pool:
                assert list(pool.map(https_status, ['/', '/dashboard'])) == [200, 401]
