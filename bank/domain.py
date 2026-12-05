"""Banking rules, independent of the web framework. Caller owns the transaction."""
import re

MAX_BALANCE = 9_000_000_000_000
MAX_TRANSFER = 100_000_000  # $1,000,000.00 per transfer (demo policy)


class BankError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def parse_amount(value):
    # Only ordinary positive decimal amounts; no floats, exponent notation or signs.
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,7}(?:\.[0-9]{1,2})?', value):
        raise BankError('Enter a positive amount with at most two decimal places.')
    whole, _, fraction = value.partition('.')
    cents = int(whole) * 100 + int(fraction.ljust(2, '0') or '0')
    if not 1 <= cents <= MAX_TRANSFER:
        raise BankError('Transfer amount must be between $0.01 and $1,000,000.00.')
    return cents


def authorize_accounts(db, account_ids, user_id):
    """Check ownership without selecting balances or transaction data."""
    for account_id in account_ids:
        if db.execute('SELECT id FROM accounts WHERE id=? AND owner_id=?',
                      (account_id, user_id)).fetchone() is None:
            raise BankError('Account not found.', 404)


def account_for_user(db, account_id, user_id):
    authorize_accounts(db, (account_id,), user_id)
    return db.execute('SELECT * FROM accounts WHERE id=? AND owner_id=?',
                      (account_id, user_id)).fetchone()


def transfer(db, user_id, source_id, destination_id, cents, now):
    if not db.in_transaction:
        raise RuntimeError('Transfers require a database transaction.')
    authorize_accounts(db, (source_id, destination_id), user_id)
    if source_id == destination_id:
        raise BankError('Choose two different accounts.')
    if type(cents) is not int or not 1 <= cents <= MAX_TRANSFER:
        raise BankError('Invalid transfer amount.')
    source = account_for_user(db, source_id, user_id)
    destination = account_for_user(db, destination_id, user_id)
    if source['frozen'] or destination['frozen']:
        raise BankError('A frozen account cannot send or receive transfers.', 409)
    if source['balance_cents'] < cents:
        raise BankError('Insufficient funds.', 409)
    if destination['balance_cents'] + cents > MAX_BALANCE:
        raise BankError('Destination balance limit exceeded.', 409)
    # The enclosing BEGIN IMMEDIATE serializes writers; the savepoint also prevents
    # partial movement if any statement fails and a caller catches the exception.
    db.execute('SAVEPOINT move_funds')
    try:
        db.execute('UPDATE accounts SET balance_cents=balance_cents-? WHERE id=?', (cents, source_id))
        db.execute('UPDATE accounts SET balance_cents=balance_cents+? WHERE id=?', (cents, destination_id))
        transfer_id = db.execute('INSERT INTO transfers(actor_id,source_id,destination_id,amount_cents,created_at) VALUES(?,?,?,?,?)',
                                 (user_id, source_id, destination_id, cents, now)).lastrowid
        db.execute('RELEASE move_funds')
        return transfer_id
    except BaseException:
        db.execute('ROLLBACK TO move_funds')
        db.execute('RELEASE move_funds')
        raise
