"""SQLite setup and demo data. No Flask dependency."""
import sqlite3
import time
from pathlib import Path
from contextlib import contextmanager
from argon2 import PasswordHasher
from argon2.low_level import Type

PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, type=Type.ID)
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
            # Older versions kept only a fixed-window count. Exact timestamps
            # cannot be recovered; conservatively retain live failures for one
            # full window after migration, then remove the obsolete table.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='login_limits'").fetchone():
                stamp = int(time.time())
                for row in db.execute('SELECT bucket,failures FROM login_limits WHERE window_start>?', (stamp-300,)).fetchall():
                    db.executemany('INSERT INTO login_failures(bucket,failed_at) VALUES(?,?)',
                                   [(row['bucket'], stamp)] * min(row['failures'], 5))
                db.execute('DROP TABLE login_limits')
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
