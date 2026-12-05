"""Threaded local-demo WSGI server: TLS, or an explicit plaintext HTTP 400.

Protocol detection runs inside request threads. TLS handshakes never block the
accept loop. Plaintext connections receive only a rejection, never the WSGI app.
"""
import socket
import ssl
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, ServerHandler, make_server

HTTP_REJECTION = (
    b'HTTP/1.1 400 Bad Request\r\n'
    b'Content-Type: text/plain; charset=utf-8\r\n'
    b'Content-Length: 19\r\n'
    b'Cache-Control: no-store\r\n'
    b'Connection: close\r\n\r\nHTTPS is required.\n'
)


class SecureRequestHandler(WSGIRequestHandler):
    def get_environ(self):
        environ = super().get_environ()
        # Only TLS sockets ever reach this handler. Proxy headers are ignored.
        environ['HTTPS'] = 'on'
        return environ

    def handle(self):
        self.raw_requestline = self.rfile.readline(65537)
        if len(self.raw_requestline) > 65536:
            self.requestline = self.request_version = self.command = ''
            self.send_error(414)
            return
        if not self.parse_request():
            return
        handler = ServerHandler(self.rfile, self.wfile, self.get_stderr(),
                                self.get_environ(), multithread=True)
        handler.request_handler = self
        handler.run(self.server.get_app())


class SecureDemoServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True

    def finish_request(self, connection, client_address):
        try:
            connection.settimeout(10)
            first = connection.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first != b'\x16':  # TLS handshake record
                connection.sendall(HTTP_REJECTION)
                return
            with self.tls_context.wrap_socket(connection, server_side=True) as secure:
                super().finish_request(secure, client_address)
        except (OSError, TimeoutError):
            # Disconnected clients and invalid/slow TLS handshakes are rejected.
            return


def create_server(app, cert, key, host='127.0.0.1', port=8443):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    server = make_server(host, port, app, server_class=SecureDemoServer,
                         handler_class=SecureRequestHandler)
    server.tls_context = context
    return server
