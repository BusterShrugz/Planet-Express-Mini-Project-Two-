"""Flask application factory and HTTP routes."""
import os
from pathlib import Path
from datetime import datetime, timezone
from flask import Flask, abort, g, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException
from .db import connect, initialize
from .domain import BankError, account_for_user, authorize_accounts, parse_amount, transfer
from .security import (apply_cookie, audit, check_csrf, csrf_token, destroy_session,
                       load_session, login_bucket, login_limited, new_session, now,
                       record_login_failure, require_role, verify_credentials)


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.environ.get('BANK_DB', str(Path.cwd() / 'data' / 'bank.sqlite3')),
        IDLE_SECONDS=900, ABSOLUTE_SECONDS=8*60*60,
        LOGIN_WINDOW_SECONDS=300, LOGIN_MAX_FAILURES=5,
        MAX_CONTENT_LENGTH=16*1024, MAX_FORM_MEMORY_SIZE=16*1024,
        TRUSTED_HOSTS=['localhost', '127.0.0.1', '[::1]'],
    )
    if config:
        app.config.update(config)
    initialize(app.config['DATABASE'])
    app.jinja_env.globals['csrf_token'] = csrf_token
    app.jinja_env.filters['money'] = lambda cents: f'${cents//100:,}.{cents%100:02d}'
    app.jinja_env.filters['utc'] = lambda stamp: datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

    @app.before_request
    def start_request():
        g.user = None
        if not request.is_secure:
            abort(400, description='HTTPS is required. Use https://localhost:8443.')
        g.db = connect(app.config['DATABASE'])
        # Deliberately serialize dynamic requests for this small demo: session
        # validation, authorization, changes and audit records share one transaction.
        g.db.execute('BEGIN IMMEDIATE')
        load_session()
        check_csrf()
        if g.session is not None:
            g.db.execute('UPDATE sessions SET last_activity=? WHERE token_hash=?',
                         (now(), g.session['token_hash']))
        # Guard invalid identifiers only after transport/CSRF/authentication.
        if request.view_args and any(isinstance(v, int) and not 0 < v <= 2**63-1
                                     for v in request.view_args.values()):
            if g.user is None:
                audit('authentication_required')
                abort(401)
            if request.path.startswith('/admin/') and g.user['role'] != 'admin':
                audit('role_denied', 'required=admin')
                abort(403)
            audit('resource_denied')
            abort(404)

    @app.after_request
    def finish_request(response):
        if g.get('db') is not None:
            if response.status_code >= 500:
                g.db.rollback()
            else:
                g.db.commit()
                apply_cookie(response)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response

    @app.teardown_request
    def close_request(_error):
        db = g.pop('db', None)
        if db is not None:
            if db.in_transaction:
                db.rollback()
            db.close()

    @app.errorhandler(HTTPException)
    def http_error(error):
        # Invalid hosts may prevent Flask from creating a URL adapter. Avoid
        # url_for (and reflecting untrusted host text) on routing failures.
        if request.url_rule is None or g.get('db') is None:
            return 'Request rejected.', error.code, {'Content-Type': 'text/plain; charset=utf-8'}
        return render_template('error.html', code=error.code, message=error.description), error.code

    @app.errorhandler(BankError)
    def bank_error(error):
        if error.status in (403, 404):
            audit('resource_denied')
        return render_template('error.html', code=error.status, message=str(error)), error.status

    @app.get('/')
    def home():
        return render_template('home.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST' and login_limited(login_bucket()):
            audit('login_rate_limited')
            return render_template('login.html', error='Too many failed attempts. Try again later.'), 429
        if g.user is not None:
            return redirect(url_for('admin_dashboard' if g.user['role']=='admin' else 'dashboard'), code=303)
        if request.method == 'GET':
            if g.session is None:
                new_session()
            return render_template('login.html')
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        bucket = login_bucket()
        user = verify_credentials(username, password) if 0 < len(username) <= 80 and 0 < len(password) <= 256 else None
        if user is None:
            record_login_failure(bucket)
            audit('login_failed')
            return render_template('login.html', error='Invalid username or password.'), 401
        # Keep the per-IP failure counter until the window expires; a valid login
        # must not reset the rate limit for other accounts.
        new_session(user['id'])
        audit('login_success', actor_id=user['id'])
        return redirect(url_for('admin_dashboard' if user['role']=='admin' else 'dashboard'), code=303)

    @app.post('/logout')
    @require_role()
    def logout():
        audit('logout')
        destroy_session()
        return redirect(url_for('home'), code=303)

    @app.get('/dashboard')
    @require_role('user')
    def dashboard():
        accounts = g.db.execute('SELECT * FROM accounts WHERE owner_id=? ORDER BY id', (g.user['id'],)).fetchall()
        return render_template('dashboard.html', accounts=accounts)

    @app.get('/accounts/<int:account_id>')
    @require_role('user')
    def account_detail(account_id):
        # Check before querying history; never trust an ID supplied by the client.
        account = account_for_user(g.db, account_id, g.user['id'])
        history = g.db.execute('''SELECT t.*, s.name AS source_name, d.name AS destination_name
            FROM transfers t JOIN accounts s ON s.id=t.source_id JOIN accounts d ON d.id=t.destination_id
            WHERE t.actor_id=? AND (t.source_id=? OR t.destination_id=?) ORDER BY t.id DESC LIMIT 100''',
            (g.user['id'], account_id, account_id)).fetchall()
        return render_template('account.html', account=account, history=history)

    @app.route('/transfer', methods=['GET', 'POST'])
    @require_role('user')
    def transfer_page():
        if request.method == 'GET':
            accounts = g.db.execute('SELECT * FROM accounts WHERE owner_id=? ORDER BY id', (g.user['id'],)).fetchall()
            return render_template('transfer.html', accounts=accounts)
        source_id = request.form.get('source_id', type=int)
        destination_id = request.form.get('destination_id', type=int)
        if not source_id or not destination_id or not all(0 < i <= 2**63-1 for i in (source_id,destination_id)):
            raise BankError('Choose valid accounts.')
        authorize_accounts(g.db, (source_id, destination_id), g.user['id'])
        cents = parse_amount(request.form.get('amount', ''))
        transfer_id = transfer(g.db, g.user['id'], source_id, destination_id, cents, now())
        audit('transfer_completed', f'transfer_id={transfer_id}')
        return redirect(url_for('account_detail', account_id=source_id), code=303)

    @app.get('/admin')
    @require_role('admin')
    def admin_dashboard():
        users = g.db.execute('SELECT id,username,active FROM users WHERE role=\'user\' ORDER BY id').fetchall()
        accounts = g.db.execute('SELECT a.*,u.username FROM accounts a JOIN users u ON u.id=a.owner_id ORDER BY a.id').fetchall()
        return render_template('admin.html', users=users, accounts=accounts)

    @app.post('/admin/accounts/<int:account_id>/freeze')
    @require_role('admin')
    def freeze_account(account_id):
        action = request.form.get('action')
        if action not in ('freeze','unfreeze'):
            raise BankError('Invalid account action.')
        updated = g.db.execute('UPDATE accounts SET frozen=? WHERE id=?', (int(action=='freeze'), account_id)).rowcount
        if not updated:
            raise BankError('Account not found.', 404)
        audit('account_'+action, f'account_id={account_id}')
        return redirect(url_for('admin_dashboard'), code=303)

    def standard_user(user_id):
        row = g.db.execute("SELECT id,active FROM users WHERE id=? AND role='user'", (user_id,)).fetchone()
        if row is None:
            raise BankError('User not found.', 404)
        return row

    @app.post('/admin/users/<int:user_id>/status')
    @require_role('admin')
    def user_status(user_id):
        standard_user(user_id)
        action = request.form.get('action')
        if action not in ('disable','enable'):
            raise BankError('Invalid user action.')
        g.db.execute('UPDATE users SET active=? WHERE id=?', (int(action=='enable'), user_id))
        if action == 'disable':
            g.db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
        audit('user_'+action, f'user_id={user_id}')
        return redirect(url_for('admin_dashboard'), code=303)

    @app.post('/admin/users/<int:user_id>/revoke')
    @require_role('admin')
    def revoke_user(user_id):
        standard_user(user_id)
        g.db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
        audit('sessions_revoked', f'user_id={user_id}')
        return redirect(url_for('admin_dashboard'), code=303)

    @app.get('/admin/audit')
    @require_role('admin')
    def audit_page():
        events = g.db.execute('''SELECT e.*,u.username FROM audit_events e LEFT JOIN users u ON u.id=e.actor_id
            ORDER BY e.id DESC LIMIT 200''').fetchall()
        return render_template('audit.html', events=events)

    return app
