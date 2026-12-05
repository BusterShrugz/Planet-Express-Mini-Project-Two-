"""Opaque, revocable server-side sessions and centralized request guards."""
import hashlib
import hmac
import re
import secrets
import time
from functools import wraps
from flask import abort, current_app, g, request
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge
from argon2.exceptions import VerificationError, InvalidHashError
from .db import PASSWORDS

COOKIE = '__Host-bank_session'
TOKEN_PATTERN = re.compile(r'[A-Za-z0-9_-]{43}')
# A real Argon2 hash makes unknown-user checks do comparable work.
DUMMY_HASH = PASSWORDS.hash(secrets.token_hex(32))


def now():
    return int(time.time())


def token_hash(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def audit(event, details='', actor_id=None):
    if actor_id is None and g.get('user') is not None:
        actor_id = g.user['id']
    g.db.execute('INSERT INTO audit_events(actor_id,event,details,created_at) VALUES(?,?,?,?)',
                 (actor_id, event, details, now()))


def load_session():
    g.session = None
    g.user = None
    g.cookie_action = None
    raw = request.cookies.get(COOKIE, '')
    if not raw:
        return
    if not TOKEN_PATTERN.fullmatch(raw):
        g.cookie_action = 'clear'
        return
    row = g.db.execute('SELECT * FROM sessions WHERE token_hash=?', (token_hash(raw),)).fetchone()
    if row is None:
        g.cookie_action = 'clear'
        return
    stamp = now()
    if stamp >= row['expires_at'] or stamp - row['last_activity'] >= current_app.config['IDLE_SECONDS']:
        g.db.execute('DELETE FROM sessions WHERE token_hash=?', (row['token_hash'],))
        audit('session_expired', actor_id=row['user_id'])
        g.cookie_action = 'clear'
        return
    if row['user_id'] is not None:
        user = g.db.execute('SELECT id,username,role,active FROM users WHERE id=? AND active=1',
                            (row['user_id'],)).fetchone()
        if user is None:
            g.db.execute('DELETE FROM sessions WHERE token_hash=?', (row['token_hash'],))
            g.cookie_action = 'clear'
            return
        g.user = user
    g.session = row


def new_session(user_id=None):
    # Never reuse an identifier across a privilege change (including login).
    if g.session is not None:
        g.db.execute('DELETE FROM sessions WHERE token_hash=?', (g.session['token_hash'],))
    stamp = now()
    # Garbage collect expired sessions whenever a session is created.
    g.db.execute('DELETE FROM sessions WHERE expires_at<=? OR last_activity<=?',
                 (stamp, stamp - current_app.config['IDLE_SECONDS']))
    raw = secrets.token_urlsafe(32)
    digest = token_hash(raw)
    g.db.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?)',
                 (digest, user_id, secrets.token_urlsafe(32), stamp, stamp,
                  stamp + current_app.config['ABSOLUTE_SECONDS']))
    g.session = g.db.execute('SELECT * FROM sessions WHERE token_hash=?', (digest,)).fetchone()
    g.cookie_action = 'set'
    g.new_token = raw


def destroy_session():
    if g.session is not None:
        g.db.execute('DELETE FROM sessions WHERE token_hash=?', (g.session['token_hash'],))
    g.session = None
    g.user = None
    g.cookie_action = 'clear'


def apply_cookie(response):
    if g.get('cookie_action') == 'set':
        response.set_cookie(COOKIE, g.new_token, secure=True, httponly=True, samesite='Lax', path='/')
    elif g.get('cookie_action') == 'clear':
        response.delete_cookie(COOKIE, secure=True, httponly=True, samesite='Lax', path='/')
    return response


def check_csrf():
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        try:
            tokens = request.form.getlist('csrf_token')
        except (BadRequest, RequestEntityTooLarge):
            tokens = []
        provided = tokens[0] if len(tokens) == 1 else ''
        if (g.session is None or not TOKEN_PATTERN.fullmatch(provided)
                or not hmac.compare_digest(provided, g.session['csrf_token'])):
            audit('csrf_rejected')
            abort(403, description='Invalid or missing security token. Reload the page and try again.')


def csrf_token():
    return g.session['csrf_token'] if g.get('session') is not None else ''


def require_role(role=None):
    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                audit('authentication_required')
                abort(401, description='Please sign in to access this page.')
            if role is not None and g.user['role'] != role:
                audit('role_denied', f'required={role}')
                abort(403, description='You do not have permission to access this page.')
            return view(*args, **kwargs)
        return wrapped
    return decorate


def verify_credentials(username, password):
    user = g.db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    try:
        stored = user['password_hash'] if user else DUMMY_HASH
        # Only the explicitly required Argon2id variant is accepted.
        valid = PASSWORDS.verify(stored, password) if stored.startswith('$argon2id$') else False
    except (VerificationError, InvalidHashError):
        valid = False
    if not valid or user is None or not user['active']:
        return None
    if PASSWORDS.check_needs_rehash(user['password_hash']):
        g.db.execute('UPDATE users SET password_hash=? WHERE id=?', (PASSWORDS.hash(password), user['id']))
    return user


def login_bucket():
    # No proxy headers are trusted. This is a small local-demo IP-based limiter.
    return hashlib.sha256((request.remote_addr or 'unknown').encode()).hexdigest()


def login_limited(bucket):
    stamp = now()
    window = current_app.config['LOGIN_WINDOW_SECONDS']
    # Keep individual failures: a fixed first-failure window drops recent failures.
    g.db.execute('DELETE FROM login_failures WHERE failed_at<=?', (stamp-window,))
    count = g.db.execute('SELECT COUNT(*) FROM login_failures WHERE bucket=? AND failed_at>?',
                         (bucket, stamp-window)).fetchone()[0]
    return count >= current_app.config['LOGIN_MAX_FAILURES']


def record_login_failure(bucket):
    g.db.execute('INSERT INTO login_failures(bucket,failed_at) VALUES(?,?)', (bucket, now()))
