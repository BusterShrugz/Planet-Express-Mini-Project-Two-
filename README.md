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

Open the same HTTPS URL. This path uses the threaded local demonstration server in `bank/server.py`; Docker continues to use Gunicorn. Native startup accepts HTTPS and returns an explicit HTTP 400 for plaintext sent to the same port. The local database and TLS files are created under `data/`. To reset local state, stop the process, delete that directory, and restart. The dependency constraints target Flask 3.1, Argon2, cryptography and Gunicorn (non-Windows); they are not a fully pinned transitive lockfile.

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
Planet-Express-Mini-Project-Two-/
├── bank/
│   ├── __init__.py
│   ├── app.py            # Flask factory, middleware and HTTP routes
│   ├── db.py             # SQLite connections, setup and demo account seeding
│   ├── schema.sql        # Users, sessions, accounts, transfers, audit and rate limits
│   ├── security.py       # Sessions, CSRF, role guards, Argon2 authentication and audit
│   ├── domain.py         # Ownership and atomic money-transfer rules
│   ├── tls.py            # Local TLS certificate generator
│   ├── server.py         # Native HTTPS server and plaintext HTTP 400 rejection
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

## Security requirements and verification

The authoritative requirements and session rejection table are in
[docs/SecurityRequirements.md](docs/SecurityRequirements.md), derived from
[docs/QualityAttributeScenarios.md](docs/QualityAttributeScenarios.md).

| ID | Requirement | Enforcement |
|---|---|---|
| SR-1 | Store credentials as Argon2id hashes. | Explicit `Type.ID` in `bank/db.py`; verification in `bank/security.py`. |
| SR-2 | Reject login submissions after 5 failed attempts in the preceding 300 seconds. | Individual failure timestamps; a rolling window; check before verification. |
| SR-3 | Reject invalid, expired, rotated, logged-out or revoked sessions. | `load_session()`, session rotation/deletion and live active-user checks. |
| SR-4 | Require authentication on protected routes. | `require_role()`. |
| SR-5 | Deny non-admin access to administrator routes. | `require_role('admin')`. |
| SR-6 | Deny foreign account views and transfers before financial-data reads. | Ownership-only queries for both accounts before balances/history or business rules. |
| SR-7 | Reject unsafe methods without a valid session-bound CSRF token. | Global `check_csrf()`, including static/unknown paths; constant-time comparison. |
| SR-8 | Reject plaintext HTTP before handlers. | Native server rejects plaintext on port 8443; Flask also rejects insecure WSGI requests. |

### Rejection order

The original unconditional status requirements overlap. The specification now
makes their priority explicit: transport (`400`), CSRF (`403`), authentication
(`401`), role (`403`), ownership (`404`), then business validation. Therefore a
revoked session on `GET /dashboard` returns `401`; on `POST /logout` it returns
`403` because the CSRF token no longer has a valid session. These clarifications
must also appear in the final submitted specification.

Unsafe requests require exactly one `csrf_token` form field. Foreign-account
transfers return `404` even if both account IDs are identical or the amount is
malformed. These checks may write audit records or clean up invalid sessions,
but cannot change banking data or read unauthorized balances/history.

Additional implemented defenses:

- HTTPS with a host-only `__Host-bank_session` cookie (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`).
- Session identifiers stored as SHA-256 hashes in SQLite, not plaintext. Tokens are 256-bit random values, not passwords; fast hashing is appropriate for this high-entropy lookup key.
- Absolute session lifetime of eight hours, idle timeout of 15 minutes, expired-session cleanup on new session creation, server-side logout and administrator revocation.
- Role and active-account status loaded from the database on every dynamic request, rather than trusting client data or a stale role claim.
- Argon2id password verification, generic failure messages, and an IP-based limit of five failed attempts in the preceding 300 seconds (local demo policy; multiple users behind one IP may share the limit).
- SQL parameters, Jinja autoescaping, restrictive Content Security Policy, no-store caching, clickjacking protection, content-type sniffing protection and no-referrer policy.
- Audit logging of login, logout, authorization denials, transfers, freeze/disable/enable and revocation events, without logging passwords or raw session tokens.
- Non-root Docker process and loopback-only published port.

## Testing

Run the security smoke suite using your existing runtime dependencies; pytest
is not required for this command. Tests use temporary databases and certificates.

Linux/macOS:

```sh
.venv/bin/python -m unittest discover -s tests -p test_security_smoke.py -v
```

Windows PowerShell:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p test_security_smoke.py -v
```

For the additional pytest suite:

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
