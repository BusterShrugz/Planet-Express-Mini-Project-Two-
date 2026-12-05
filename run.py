"""Launch locally with HTTPS, or use Gunicorn in Docker."""
import argparse
import os
from pathlib import Path
from bank.db import initialize
from bank.tls import ensure_tls
from bank.server import create_server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--docker', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    root = Path(__file__).resolve().parent
    data = Path(os.environ.get('BANK_DATA', str(root / 'data'))).resolve()
    data.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault('BANK_DB', str(data / 'bank.sqlite3'))
    initialize(os.environ['BANK_DB'])
    cert, key = ensure_tls(data / 'tls')
    print('Open https://localhost:8443 (local demo certificate).', flush=True)
    if args.docker:
        os.execvp('gunicorn', ['gunicorn', '--bind', '0.0.0.0:8443', '--workers', '1', '--threads', '4',
                               '--certfile', cert, '--keyfile', key, 'bank.app:create_app()'])
    else:
        from bank.app import create_app
        # Retain the same run.py command, while returning a real HTTP 400
        # for plaintext requests rather than only failing the TLS handshake.
        with create_server(create_app(), cert, key) as server:
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    main()
