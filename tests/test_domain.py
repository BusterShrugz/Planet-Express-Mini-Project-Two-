import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
from bank.db import connect, initialize, transaction, PASSWORDS
from bank.domain import BankError, parse_amount, transfer
from bank.tls import ensure_tls
from cryptography import x509


@pytest.fixture
def path(tmp_path):
    path = tmp_path / 'bank.sqlite3'
    initialize(path)
    return path


@pytest.mark.parametrize('text,cents',[('1',100),('0.01',1),('12.3',1230),('123.45',12345),('1000000.00',100000000)])
def test_valid_amounts(text,cents):
    assert parse_amount(text)==cents


@pytest.mark.parametrize('text',['','0','0.00','-1','+1','1.001','1e3','NaN','Infinity',' 1','1000000.01','１２','1,000','1.'])
def test_invalid_amounts(text):
    with pytest.raises(BankError):
        parse_amount(text)


def balances(db):
    return tuple(r[0] for r in db.execute('SELECT balance_cents FROM accounts ORDER BY id'))


def test_seed_and_password_hashes(path):
    initialize(path)
    with connect(path) as db:
        users=db.execute('SELECT * FROM users ORDER BY id').fetchall()
        assert len(users)==3
        assert users[0]['password_hash'].startswith('$argon2id$')
        assert PASSWORDS.verify(users[0]['password_hash'],'DemoUser1!2026')
        assert balances(db)==(125000,350000,125000,350000)


def test_transfer_and_conservation(path):
    db=connect(path)
    try:
        with transaction(db):
            before=balances(db)
            assert transfer(db,1,1,2,2500,100)==1
            after=balances(db)
            assert after==(122500,352500,125000,350000)
            assert sum(before)==sum(after)
        assert db.execute('SELECT count(*) FROM transfers').fetchone()[0]==1
    finally:
        db.close()


@pytest.mark.parametrize('source,destination,amount,status',[(1,3,100,404),(3,1,100,404),(1,1,100,400),(1,2,125001,409),(1,2,-1,400)])
def test_denied_transfer_no_changes(path,source,destination,amount,status):
    db=connect(path)
    try:
        with transaction(db):
            before=balances(db)
            with pytest.raises(BankError) as e:
                transfer(db,1,source,destination,amount,100)
            assert e.value.status==status
            assert balances(db)==before
            assert db.execute('SELECT count(*) FROM transfers').fetchone()[0]==0
    finally:
        db.close()


def test_frozen_account(path):
    db=connect(path)
    try:
        with transaction(db):
            db.execute('UPDATE accounts SET frozen=1 WHERE id=2')
            with pytest.raises(BankError,match='frozen'):
                transfer(db,1,1,2,1,100)
            assert balances(db)==(125000,350000,125000,350000)
    finally:
        db.close()


def test_atomic_rollback_on_insert_failure(path):
    db=connect(path)
    try:
        with transaction(db):
            db.execute("CREATE TRIGGER fail_transfer BEFORE INSERT ON transfers BEGIN SELECT RAISE(ABORT,'test failure'); END")
            with pytest.raises(sqlite3.IntegrityError):
                transfer(db,1,1,2,100,100)
            assert balances(db)==(125000,350000,125000,350000)
            assert db.execute('SELECT count(*) FROM transfers').fetchone()[0]==0
    finally:
        db.close()


def test_concurrent_transfers_cannot_overdraw(path):
    def move():
        db=connect(path)
        try:
            with transaction(db):
                transfer(db,1,1,2,100000,100)
            return True
        except BankError:
            return False
        finally:
            db.close()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda _: move(), range(2)))
    assert sorted(results)==[False,True]
    db=connect(path)
    try:
        assert balances(db)==(25000,450000,125000,350000)
        assert db.execute('SELECT count(*) FROM transfers').fetchone()[0]==1
    finally:
        db.close()


def test_local_tls(tmp_path):
    cert,key=ensure_tls(tmp_path)
    assert ensure_tls(tmp_path)==(cert,key)
    parsed=x509.load_pem_x509_certificate(Path(cert).read_bytes())
    assert 'localhost' in parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert Path(key).exists()


def test_every_seeded_password_uses_argon2id(path):
    db = connect(path)
    try:
        assert all(row['password_hash'].startswith('$argon2id$')
                   for row in db.execute('SELECT password_hash FROM users'))
    finally:
        db.close()


def test_legacy_limiter_migration_is_conservative_and_idempotent(path):
    import time
    db = connect(path)
    try:
        db.execute('CREATE TABLE login_limits(bucket TEXT PRIMARY KEY, failures INTEGER, window_start INTEGER)')
        db.execute('INSERT INTO login_limits VALUES(?,?,?)', ('live', 5, int(time.time()) - 10))
        db.execute('INSERT INTO login_limits VALUES(?,?,?)', ('expired', 5, 0))
    finally:
        db.close()
    initialize(path)
    initialize(path)
    db = connect(path)
    try:
        assert db.execute("SELECT COUNT(*) FROM login_failures WHERE bucket='live'").fetchone()[0] == 5
        assert db.execute("SELECT COUNT(*) FROM login_failures WHERE bucket='expired'").fetchone()[0] == 0
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='login_limits'").fetchone()
    finally:
        db.close()
