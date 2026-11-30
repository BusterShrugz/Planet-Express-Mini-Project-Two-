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
