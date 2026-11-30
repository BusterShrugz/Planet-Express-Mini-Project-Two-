# Planet-Express-Mini-Project-Two-
Secure-by-Design &amp; Adversarial Session Analysis Parts One and Two


## Demo Bank

A local mock banking portal demonstrating secure-by-design authentication, server-side session lifecycle management and role/ownership-based authorization. All accounts, balances and credentials are fictional.

## Start the application (recommended)

Prerequisite: Docker with the Compose v2 plugin (Docker Desktop on macOS/Windows, Docker Engine plus Compose on Linux). No external database or other service is required. The Python base image supports common x86-64 and ARM64 platforms; the project does not force an architecture.

From the project root:

```sh
docker compose up --build
```

Open **https://localhost:8443** in your browser. The container publishes only on the host loopback interface. The application generates a self-signed localhost TLS certificate on its first run and stores it in the data volume. Your browser will report that it does not trust this certificate. For this isolated local demo only, inspect the certificate and accept the localhost exception if permitted by your browser, or configure local certificate trust. Do not accept certificate warnings on real sites. Do not switch the app to HTTP: the session cookie is intentionally Secure. A new local certificate is created if the volume is reset. Do not commit the private key or the database.

### Test accounts

| Username | Password | Role |
|---|---|---|
| `user1` | `DemoUser1!2026` | Standard user |
| `user2` | `DemoUser2!2026` | Standard user |
| `admin` | `DemoAdmin!2026` | Administrator |

Each standard user starts with a checking account containing $1,250.00 and a savings account containing $3,500.00. On a fresh database, user1 owns accounts 1 and 2; user2 owns accounts 3 and 4. The administrator does not have a personal account. There is deliberately no registration, external transfer, payment gateway, or real financial integration.

To stop the application, press Ctrl+C or run `docker compose down`. The named `bank_data` volume preserves users, accounts, sessions, audit logs and the TLS certificate across restarts. **To reset all demo data**, run `docker compose down -v` and then `docker compose up --build` (this deletes the demo volume, including the local certificate).

## Run without Docker (optional)

Use Python 3.12. The following commands work from the repository root. Activation is optional.

**Linux/macOS**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run.py
```

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe run.py
```

Open the same HTTPS URL. This path uses Flask's local development server with debugging and reloading disabled; Docker uses Gunicorn. The local database and TLS files are created under `data/`. To reset local state, stop the process, delete that directory, and restart. The dependency constraints target Flask 3.1, Argon2, cryptography and Gunicorn (non-Windows); they are not a fully pinned transitive lockfile.

## Features and permission model

| Operation | Anonymous | Standard user | Administrator |
|---|---|---|---|
| Home, sign in | Yes | Yes (redirect on sign-in) | Yes (redirect on sign-in) |
| View own accounts / history | No | Yes | No personal accounts |
| View another user's account via user routes | No | No | No |
| Transfer between own accounts | No | Yes, if both accounts are active | No |
| View all accounts via admin dashboard | No | No | Yes |
| Freeze / unfreeze accounts | No | No | Yes |
| Disable / enable standard users | No | No | Yes |
| Revoke all sessions for a standard user | No | No | Yes |
| View security audit log | No | No | Yes |
| Logout | No | Yes | Yes |

The administrator is deliberately not permitted to transfer users' funds. Transfers cannot overdraw accounts, exceed the demo transfer limit ($1 million), or involve frozen accounts. Money is stored as integer cents, not floating-point values. Successful transfers debit, credit and insert a history record in the same transaction.

## Source structure

```text
secure-bank/
├── src/
│   ├── __init__.py
│   ├── app.py            # Flask factory, middleware and HTTP routes
│   ├── db.py             # SQLite connections, setup and demo account seeding
│   ├── schema.sql        # Users, sessions, accounts, transfers, audit and rate limits
│   ├── security.py       # Sessions, CSRF, role guards, Argon2 authentication and audit
│   ├── domain.py         # Ownership and atomic money-transfer rules
│   ├── tls.py            # Local TLS certificate generator
│   ├── templates/       # Jinja HTML pages
│   └── static/style.css # Responsive UI
├── tests/
│   ├── test_domain.py    # Database, validation, concurrency and TLS tests
│   └── test_web.py       # Flask authentication and authorization integration tests
├── run.py               # Launch entry point
├── requirements.txt
├── requirements-dev.txt
├── Dockerfile
├── compose.yaml
└── README.md
```

### Request lifecycle

1. Browser connects using HTTPS. The Flask application rejects non-HTTPS requests and uses a host allowlist for localhost.
2. `start_request()` starts a SQLite `BEGIN IMMEDIATE` transaction and calls `load_session()` to look up the hash of the opaque cookie value, verify expiration and reload the current user's role and active status.
3. All unsafe HTTP methods must pass the session-linked synchronizer CSRF token check. The login GET creates an anonymous session so login itself is also protected.
4. Route decorators verify authentication and role. Standard-user account queries additionally constrain `owner_id` to the current user; both sides of a transfer are checked.
5. The application performs the operation and logs selected events. `finish_request()` commits the transaction (or rolls it back on server errors), sets or deletes cookies and attaches response security headers. Teardown rolls back any unfinished transaction and closes the connection.

SQLite serializes writers in this design, including activity timestamp updates. This keeps authorization and operations in one consistent transaction for a low-traffic course demo; it is not a scalable banking architecture.

### HTTP endpoints

| Method | Path | Access |
|---|---|---|
| GET | `/` | Public |
| GET, POST | `/login` | Anonymous login flow |
| POST | `/logout` | Authenticated + CSRF |
| GET | `/dashboard` | Standard user |
| GET | `/accounts/<account_id>` | Owner |
| GET, POST | `/transfer` | Standard user; POST requires CSRF and ownership |
| GET | `/admin` | Administrator |
| GET | `/admin/audit` | Administrator |
| POST | `/admin/accounts/<account_id>/freeze` | Administrator + CSRF |
| POST | `/admin/users/<user_id>/status` | Administrator + CSRF |
| POST | `/admin/users/<user_id>/revoke` | Administrator + CSRF |

Unauthorized GET requests receive 401, role violations receive 403, and ownership violations receive 404 to avoid confirming whether a private account exists. Unsafe requests with missing or invalid CSRF tokens receive 403 before role checks. Successful POSTs redirect with 303. Business-rule conflicts (e.g. insufficient funds) return 409.

## Security design / candidate specification requirements

| ID | Requirement | Enforcement | Verification |
|---|---|---|---|
| SR-01 | All stored demo user passwords shall use Argon2id hashes. | `db.py`, `security.py` | Inspect seeded password hashes and verify credentials. |
| SR-02 | Every new session identifier shall contain 32 bytes of cryptographically secure randomness. | `security.new_session()` | Inspect `secrets.token_urlsafe(32)` and cookie format; test session creation. |
| SR-03 | Successful login shall generate a new session identifier and invalidate the preceding login-flow identifier. | `security.new_session()` | Check rotation and old-token rejection. |
| SR-04 | Every request to a protected resource using a session identifier invalidated by logout shall be rejected. | `security.destroy_session()`, `load_session()` | Replay invalidated token in local integration tests. |
| SR-05 | Sessions shall be rejected after 900 seconds of inactivity. | `security.load_session()` | Expire stored activity timestamp in a controlled test. |
| SR-06 | Standard users shall not read or transfer funds from/to accounts owned by another user. | `domain.account_for_user()`, `domain.transfer()`, `app.dashboard()` | Test both transfer endpoints and account views. |
| SR-07 | Administrator-only routes shall reject all non-administrator sessions. | `security.require_role('admin')` | Test admin reads and state-changing routes as a normal user. |
| SR-08 | Unsafe browser requests shall be rejected without a valid session-linked CSRF token. | `security.check_csrf()` | Test missing, malformed and incorrect tokens. |

Additional implemented defenses:

- HTTPS with a host-only `__Host-bank_session` cookie (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`).
- Session identifiers stored as SHA-256 hashes in SQLite, not plaintext. Tokens are 256-bit random values, not passwords; fast hashing is appropriate for this high-entropy lookup key.
- Absolute session lifetime of eight hours, idle timeout of 15 minutes, expired-session cleanup on new session creation, server-side logout and administrator revocation.
- Role and active-account status loaded from the database on every dynamic request, rather than trusting client data or a stale role claim.
- Argon2id password verification, generic failure messages, and an IP-based limit of five failed attempts per five-minute window (local demo policy; multiple users behind one IP may share the limit).
- SQL parameters, Jinja autoescaping, restrictive Content Security Policy, no-store caching, clickjacking protection, content-type sniffing protection and no-referrer policy.
- Audit logging of login, logout, authorization denials, transfers, freeze/disable/enable and revocation events, without logging passwords or raw session tokens.
- Non-root Docker process and loopback-only published port.

## Testing

Use a local virtual environment (the production Docker image intentionally excludes test dependencies). Tests use isolated temporary SQLite databases, not the running demo database.

Linux/macOS:

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Windows PowerShell:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q
```

The test suite covers password hashing and seed idempotency; decimal amount validation; conservation of money; cross-user account access; insufficient funds; frozen accounts; rollback on database errors; concurrent overdraft prevention; local TLS certificate generation; HTTP rejection; cookie flags; login rotation; logout invalidation; expiration; administrator restrictions; CSRF; login throttling; and session revocation.

Suggested manual smoke test: start the app, sign in as user1, transfer $10.25 between checking and savings, confirm balances and history, sign out, sign in as user2 and verify user1's account details are unavailable, then sign in as admin in a separate browser profile and freeze an account or revoke user1's session. Use only the seeded local demo accounts.
