"""SQLite setup and demo data. No Flask dependency."""
import sqlite3
from pathlib import Path
from contextlib import contextmanager
from argon2 import PasswordHasher

PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
DEMO_USERS = (
    ('user1', 'DemoUser1!2026', 'user'),
    ('user2', 'DemoUser2!2026', 'user'),
    ('admin', 'DemoAdmin!2026', 'admin'),
)


def connect(path):
    db = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys = ON')
    db.execute('PRAGMA busy_timeout = 10000')
    return db


@contextmanager
def transaction(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise


def initialize(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = connect(path)
    try:
        db.execute('PRAGMA journal_mode = WAL')
        db.executescript(Path(__file__).with_name('schema.sql').read_text(encoding='utf-8'))
        with transaction(db):
            if db.execute("SELECT 1 FROM app_metadata WHERE key='seeded'").fetchone():
                return
            for username, password, role in DEMO_USERS:
                uid = db.execute('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)',
                                 (username, PASSWORDS.hash(password), role)).lastrowid
                if role == 'user':
                    db.executemany('INSERT INTO accounts(owner_id,name,balance_cents) VALUES(?,?,?)',
                                   [(uid, 'Checking', 125000), (uid, 'Savings', 350000)])
            db.execute("INSERT INTO app_metadata VALUES('seeded','1')")
    finally:
        db.close()
