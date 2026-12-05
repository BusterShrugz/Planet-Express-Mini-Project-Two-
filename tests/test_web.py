"""Integration tests: run after installing requirements-dev.txt."""
import re
import pytest
from bank.app import create_app
from bank.db import connect
from bank.security import COOKIE, token_hash

BASE='https://localhost:8443'
PASSWORDS={'user1':'DemoUser1!2026','user2':'DemoUser2!2026','admin':'DemoAdmin!2026'}


@pytest.fixture
def app(tmp_path):
    return create_app({'TESTING':True,'DATABASE':str(tmp_path/'test.sqlite3')})


def get(client,path):
    return client.get(path,base_url=BASE)


def post(client,path,**fields):
    return client.post(path,base_url=BASE,data=fields)


def csrf(response):
    return re.search(r'name="csrf_token" value="([A-Za-z0-9_-]{43})"',response.get_data(as_text=True)).group(1)


def cookie(client):
    return client.get_cookie(COOKIE,domain='localhost').value


def replay(app,raw):
    client=app.test_client()
    client.set_cookie(COOKIE,raw,domain='localhost',secure=True)
    return client


def login(client,username='user1'):
    form=get(client,'/login')
    assert form.status_code==200
    response=post(client,'/login',username=username,password=PASSWORDS[username],csrf_token=csrf(form))
    assert response.status_code==303
    return get(client,'/admin' if username=='admin' else '/dashboard')


def sql(app,query,params=()):
    db=connect(app.config['DATABASE'])
    try:
        return db.execute(query,params).fetchall()
    finally:
        db.close()


def test_public_and_anonymous(app):
    c=app.test_client()
    assert get(c,'/').status_code==200
    for path in ['/dashboard','/accounts/1','/transfer','/admin','/admin/audit']:
        assert get(c,path).status_code==401
    assert c.get('/',base_url='http://localhost:8443').status_code==400
    assert c.get('/',base_url='https://bad.example').status_code==400


def test_session_cookie_rotation_and_storage(app):
    c=app.test_client()
    form=get(c,'/login'); old=cookie(c)
    header=form.headers['Set-Cookie']
    assert all(x in header for x in ('Secure','HttpOnly','SameSite=Lax','Path=/'))
    assert 'Domain=' not in header
    assert post(c,'/login',username='user1',password=PASSWORDS['user1'],csrf_token=csrf(form)).status_code==303
    new=cookie(c)
    assert new!=old and len(new)==43
    assert not sql(app,'SELECT * FROM sessions WHERE token_hash=?',(token_hash(old),))
    row=sql(app,'SELECT * FROM sessions WHERE token_hash=?',(token_hash(new),))[0]
    assert row['user_id']==1 and new not in tuple(row)
    assert get(replay(app,old),'/dashboard').status_code==401
    assert get(c,'/dashboard').headers['Cache-Control']=='no-store'


def test_logout_rejects_old_token(app):
    c=app.test_client(); page=login(c); old=cookie(c)
    assert post(c,'/logout',csrf_token=csrf(page)).status_code==303
    assert c.get_cookie(COOKIE,domain='localhost') is None
    assert get(replay(app,old),'/dashboard').status_code==401
    assert not sql(app,'SELECT * FROM sessions WHERE token_hash=?',(token_hash(old),))


@pytest.mark.parametrize('field',['last_activity','expires_at'])
def test_session_expiration(app,field):
    c=app.test_client(); login(c); raw=cookie(c)
    sql(app,f'UPDATE sessions SET {field}=0 WHERE token_hash=?',(token_hash(raw),))
    assert get(c,'/dashboard').status_code==401
    assert not sql(app,'SELECT * FROM sessions WHERE token_hash=?',(token_hash(raw),))


def test_ownership_and_role(app):
    c=app.test_client(); page=login(c); t=csrf(page)
    assert get(c,'/accounts/1').status_code==200
    assert get(c,'/accounts/3').status_code==404
    assert get(c,'/accounts/9223372036854775808').status_code==404
    assert get(c,'/admin').status_code==403
    assert get(c,'/admin/audit').status_code==403
    assert post(c,'/admin/accounts/1/freeze',csrf_token=t,action='freeze').status_code==403
    assert post(c,'/transfer',csrf_token=t,source_id='1',destination_id='3',amount='10').status_code==404
    assert not sql(app,'SELECT * FROM transfers')
    other=app.test_client(); login(other,'user2')
    assert get(other,'/accounts/1').status_code==404
    assert get(other,'/accounts/3').status_code==200


def test_csrf_and_successful_transfer(app):
    c=app.test_client(); page=login(c); t=csrf(page)
    fields={'source_id':'1','destination_id':'2','amount':'10.25'}
    assert post(c,'/transfer',**fields).status_code==403
    assert post(c,'/transfer',csrf_token='wrong',**fields).status_code==403
    assert post(c,'/transfer',csrf_token='é'*43,**fields).status_code==403
    assert not sql(app,'SELECT * FROM transfers')
    assert post(c,'/transfer',csrf_token=t,**fields).status_code==303
    assert [r[0] for r in sql(app,'SELECT balance_cents FROM accounts WHERE owner_id=1 ORDER BY id')]==[123975,351025]
    assert b'$10.25' in get(c,'/accounts/1').data
    assert post(c,'/logout').status_code==403
    assert get(c,'/dashboard').status_code==200


def test_login_csrf_and_rate_limit(app):
    c=app.test_client(); form=get(c,'/login'); t=csrf(form)
    assert post(c,'/login',username='user1',password=PASSWORDS['user1']).status_code==403
    for _ in range(5):
        assert post(c,'/login',username='user1',password='invalid',csrf_token=t).status_code==401
    assert post(c,'/login',username='user1',password=PASSWORDS['user1'],csrf_token=t).status_code==429
    assert not sql(app,'SELECT * FROM sessions WHERE user_id IS NOT NULL')


def test_admin_freeze_revoke_disable(app):
    u=app.test_client(); page=login(u); user_token=cookie(u); t=csrf(page)
    a=app.test_client(); admin=login(a,'admin'); at=csrf(admin)
    assert get(a,'/admin/audit').status_code==200
    assert get(a,'/dashboard').status_code==403
    assert post(a,'/admin/accounts/1/freeze',csrf_token=at,action='freeze').status_code==303
    assert post(u,'/transfer',csrf_token=t,source_id='1',destination_id='2',amount='1').status_code==409
    assert post(a,'/admin/accounts/1/freeze',csrf_token=at,action='unfreeze').status_code==303
    assert post(a,'/admin/users/1/revoke',csrf_token=at).status_code==303
    assert get(replay(app,user_token),'/dashboard').status_code==401
    login(u); fresh=cookie(u)
    assert post(a,'/admin/users/1/status',csrf_token=at,action='disable').status_code==303
    assert get(replay(app,fresh),'/dashboard').status_code==401
    form=get(u,'/login')
    assert post(u,'/login',username='user1',password=PASSWORDS['user1'],csrf_token=csrf(form)).status_code==401
    assert post(a,'/admin/users/1/status',csrf_token=at,action='enable').status_code==303
    assert login(u).status_code==200
    assert sql(app,"SELECT * FROM audit_events WHERE event='sessions_revoked'")


def test_rolling_window_preserves_recent_failures(app, monkeypatch):
    import bank.security as security
    stamp = [1000]
    monkeypatch.setattr(security, 'now', lambda: stamp[0])
    monkeypatch.setattr('bank.app.now', lambda: stamp[0])
    c = app.test_client()
    t = csrf(get(c, '/login'))
    for value in (1000, 1296, 1297, 1298, 1299):
        stamp[0] = value
        assert post(c, '/login', username='user1', password='wrong', csrf_token=t).status_code == 401
    stamp[0] = 1300  # Exactly 300 seconds: only the first failure expires.
    assert post(c, '/login', username='user1', password='wrong', csrf_token=t).status_code == 401
    stamp[0] = 1301
    def must_not_verify(*args):
        pytest.fail('Rate-limited login reached credential verification')
    monkeypatch.setattr('bank.app.verify_credentials', must_not_verify)
    assert post(c, '/login', username='user1', password=PASSWORDS['user1'], csrf_token=t).status_code == 429
    assert len(sql(app, 'SELECT * FROM login_failures')) == 5


def test_limit_does_not_reset_on_success_and_is_per_ip(app):
    c = app.test_client()
    t = csrf(get(c, '/login'))
    for _ in range(4):
        assert post(c, '/login', username='user1', password='wrong', csrf_token=t).status_code == 401
    assert post(c, '/login', username='user1', password=PASSWORDS['user1'], csrf_token=t).status_code == 303
    page = get(c, '/dashboard')
    assert post(c, '/logout', csrf_token=csrf(page)).status_code == 303
    t = csrf(get(c, '/login'))
    assert post(c, '/login', username='user1', password='wrong', csrf_token=t).status_code == 401
    assert post(c, '/login', username='user1', password=PASSWORDS['user1'], csrf_token=t).status_code == 429
    other = app.test_client()
    token = csrf(other.get('/login', base_url=BASE, environ_overrides={'REMOTE_ADDR': '192.0.2.2'}))
    assert other.post('/login', base_url=BASE, data={'username': 'user2', 'password': PASSWORDS['user2'],
                      'csrf_token': token}, environ_overrides={'REMOTE_ADDR': '192.0.2.2'}).status_code == 303


def test_unknown_username_uses_dummy_hash(app, monkeypatch):
    import bank.security as security
    from unittest.mock import Mock
    hasher = Mock(wraps=security.PASSWORDS)
    monkeypatch.setattr(security, 'PASSWORDS', hasher)
    c = app.test_client()
    token = csrf(get(c, '/login'))
    response = post(c, '/login', username='nonexistent', password='wrong', csrf_token=token)
    assert response.status_code == 401
    assert b'Invalid username or password.' in response.data
    hasher.verify.assert_called_once_with(security.DUMMY_HASH, 'wrong')


@pytest.mark.parametrize('path', ['/logout', '/transfer', '/admin/users/1/revoke'])
def test_anonymous_post_rejection_precedence(app, path):
    c = app.test_client()
    assert post(c, path).status_code == 403
    token = csrf(get(c, '/login'))
    assert post(c, path, csrf_token=token).status_code == 401


@pytest.mark.parametrize('method,path', [('POST', '/static/style.css'), ('DELETE', '/static/style.css'),
                                        ('PUT', '/unknown'), ('PATCH', '/dashboard'), ('TRACE', '/')])
def test_global_csrf_precedes_routes(app, method, path):
    assert app.test_client().open(path, method=method, base_url=BASE).status_code == 403


def test_csrf_rejects_foreign_duplicate_and_oversized_tokens(app):
    from werkzeug.datastructures import MultiDict
    c = app.test_client()
    page = login(c)
    token = csrf(page)
    other = app.test_client()
    foreign = csrf(get(other, '/login'))
    assert post(c, '/logout', csrf_token=foreign).status_code == 403
    assert c.post('/logout', base_url=BASE,
                  data=MultiDict([('csrf_token', token), ('csrf_token', token)])).status_code == 403
    assert post(c, '/logout', csrf_token='x' * 20000).status_code == 403
    assert get(c, '/dashboard').status_code == 200


def test_bad_csrf_does_not_extend_idle_deadline(app, monkeypatch):
    import bank.security as security
    stamp = [1000]
    monkeypatch.setattr(security, 'now', lambda: stamp[0])
    monkeypatch.setattr('bank.app.now', lambda: stamp[0])
    c = app.test_client()
    login(c)
    raw = cookie(c)
    stamp[0] = 1100
    assert post(c, '/logout').status_code == 403
    assert sql(app, 'SELECT last_activity FROM sessions WHERE token_hash=?', (token_hash(raw),))[0][0] == 1000


@pytest.mark.parametrize('field,deadline', [('last_activity', 900), ('expires_at', 28800)])
def test_exact_expiration_boundaries(app, monkeypatch, field, deadline):
    import bank.security as security
    stamp = [1000]
    monkeypatch.setattr(security, 'now', lambda: stamp[0])
    monkeypatch.setattr('bank.app.now', lambda: stamp[0])
    c = app.test_client()
    login(c)
    raw = cookie(c)
    if field == 'expires_at':
        # Keep idle activity fresh so the absolute deadline is the deciding check.
        stamp[0] = 1000 + deadline - 1
        sql(app, 'UPDATE sessions SET last_activity=? WHERE token_hash=?', (stamp[0], token_hash(raw)))
    else:
        stamp[0] = 1000 + deadline - 1
    assert get(c, '/dashboard').status_code == 200
    if field == 'last_activity':
        # Restore the original activity timestamp after the accepted GET.
        sql(app, 'UPDATE sessions SET last_activity=1000 WHERE token_hash=?', (token_hash(raw),))
    stamp[0] = 1000 + deadline
    assert get(c, '/dashboard').status_code == 401
    assert c.get_cookie(COOKIE, domain='localhost') is None
    assert get(replay(app, raw), '/dashboard').status_code == 401


@pytest.mark.parametrize('raw', ['bad', 'é'*43, 'A'*43])
def test_malformed_or_unknown_session(app, raw):
    # Unicode is exercised directly in a request context because cookie clients
    # may quote non-ASCII values differently.
    c = replay(app, raw)
    assert get(c, '/dashboard').status_code == 401


@pytest.mark.parametrize('path', ['/admin/accounts/0/freeze', '/admin/accounts/9223372036854775808/freeze',
                                  '/admin/users/1/status', '/admin/users/1/revoke'])
def test_all_admin_writes_deny_standard_users(app, path):
    c = app.test_client()
    token = csrf(login(c))
    assert post(c, path, csrf_token=token, action='disable').status_code == 403
    assert sql(app, 'SELECT active FROM users WHERE id=1')[0][0] == 1
    assert sql(app, 'SELECT frozen FROM accounts WHERE id=1')[0][0] == 0


@pytest.mark.parametrize('source,destination,amount', [('3', '3', '10'), ('1', '3', 'garbage'),
                                                      ('3', '1', '10'), ('1', '3', '10')])
def test_ownership_precedes_business_checks_and_balance_reads(app, monkeypatch, source, destination, amount):
    c = app.test_client()
    token = csrf(login(c))
    before = [tuple(row) for row in sql(app, 'SELECT * FROM accounts ORDER BY id')]
    queries = []
    original = connect
    def traced(path):
        db = original(path)
        db.set_trace_callback(queries.append)
        return db
    monkeypatch.setattr('bank.app.connect', traced)
    assert post(c, '/transfer', source_id=source, destination_id=destination,
                amount=amount, csrf_token=token).status_code == 404
    assert not any('SELECT * FROM accounts' in q or 'SELECT balance_cents' in q for q in queries)
    assert [tuple(row) for row in sql(app, 'SELECT * FROM accounts ORDER BY id')] == before
    assert not sql(app, 'SELECT * FROM transfers')


def test_expired_session_post_is_csrf_denied(app):
    c = app.test_client()
    token = csrf(login(c))
    sql(app, 'UPDATE sessions SET expires_at=0')
    assert post(c, '/logout', csrf_token=token).status_code == 403
    assert get(c, '/dashboard').status_code == 401


def test_security_denials_are_audited_without_secrets(app):
    c = app.test_client()
    assert get(c, '/dashboard').status_code == 401
    page = login(c)
    raw = cookie(c)
    token = csrf(page)
    assert get(c, '/admin').status_code == 403
    assert get(c, '/accounts/3').status_code == 404
    assert post(c, '/logout').status_code == 403
    rows = sql(app, 'SELECT event,details FROM audit_events')
    assert {'authentication_required', 'role_denied', 'resource_denied', 'csrf_rejected'} <= {r['event'] for r in rows}
    details = repr([tuple(row) for row in rows])
    assert raw not in details and token not in details and PASSWORDS['user1'] not in details


def test_concurrent_login_attempts_cannot_bypass_limit(app):
    from concurrent.futures import ThreadPoolExecutor
    clients = [app.test_client() for _ in range(6)]
    tokens = [csrf(get(c, '/login')) for c in clients]
    def attempt(item):
        client, token = item
        return post(client, '/login', username='user1', password='wrong', csrf_token=token).status_code
    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(attempt, zip(clients, tokens)))
    assert sorted(statuses) == [401, 401, 401, 401, 401, 429]
    assert len(sql(app, 'SELECT * FROM login_failures')) == 5
