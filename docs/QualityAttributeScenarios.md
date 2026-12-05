# Quality Attribute Scenarios

Request rejection follows the ordered checks in [SecurityRequirements.md](SecurityRequirements.md): transport, CSRF, authentication/role, ownership, then business validation. HTTP status measures below apply after earlier checks pass; unsafe requests with invalid sessions or CSRF tokens return `403` before authentication. Zero unauthorized state changes means no changes to banking data; audit and session housekeeping are permitted.

## QAS-1: Authentication & Credential Protection

| QAS Component | Description |
|---|---|
| **Source** | An unauthenticated external actor. |
| **Stimulus** | Submits repeated login attempts with invalid credentials from a single IP address, or obtains read access to the user credential store. |
| **Environment** | Normal operation. |
| **Artifact** | Authentication service and user credential store. |
| **Response** | Passwords are stored and verified using Argon2id, with equivalent dummy-hash work performed for unknown usernames. Failed logins return a generic authentication error (`401`), increment the per-IP failure counter, and are logged. Once 5 failed attempts occur within 300 seconds, subsequent login attempts from that IP are blocked prior to credential verification and logged as rate-limited. |
| **Response Measure** | 100% of stored passwords use Argon2id hashes with zero plaintext exposure. The 6th and subsequent login attempts from the same IP within 300 seconds are rejected with HTTP `429` without authenticating. |

---

## QAS-2: Server-Side Session Lifecycle Management

| QAS Component | Description |
|---|---|
| **Source** | An unauthenticated visitor, authenticated user, or attacker. |
| **Stimulus** | Logs in while holding a pre-login session cookie, leaves a session idle or open past its lifetime, logs out, or has their account disabled or sessions revoked by an administrator, and then replays the prior session cookie on a protected route. |
| **Environment** | Normal operation. |
| **Artifact** | Session management module and server-side session store. |
| **Response** | New sessions receive a 256-bit (32-byte) cryptographically random identifier stored server-side as a SHA-256 hash. Successful authentication invalidates any preceding session and issues a fresh identifier. Every HTTPS request reaching the application validates session existence, idle timeout, absolute lifetime, and current user active status. Logout deletes the session server-side and clears the client cookie. Administrative revocation deletes sessions immediately; each affected browser cookie is cleared when it next presents the revoked token. |
| **Response Measure** | 100% of session identifiers contain 256 bits of cryptographic randomness. 100% of replayed pre-login, post-logout, revoked, idle-expired (>= 900 s), or absolute-expired (>= 8 h) tokens are rejected with HTTP `401` on protected endpoints. |

---

## QAS-3: Role-Based & Resource-Ownership Access Control

| QAS Component | Description |
|---|---|
| **Source** | An unauthenticated visitor or an authenticated standard user. |
| **Stimulus** | Requests administrator endpoints (user/account management or audit logs), or attempts to view or transfer funds involving an account owned by another user. |
| **Environment** | Normal operation. |
| **Artifact** | Authorization guards, banking domain rules, and account/transfer endpoints. |
| **Response** | Unauthenticated requests to protected routes are denied and audited. Standard users requesting administrator routes are denied based on role and audited. Standard users attempting to view or transfer to/from another user's account fail ownership verification before any balance or transaction data is accessed or modified, and the denial is audited. |
| **Response Measure** | 100% of unauthenticated requests to protected routes return HTTP `401`. 100% of non-admin requests to admin routes return HTTP `403`. 100% of cross-user account and transfer attempts return HTTP `404`, without confirming account existence, and produce zero unauthorized state changes. |

---

## QAS-4: Request Integrity & Transport Protection

| QAS Component | Description |
|---|---|
| **Source** | A malicious third-party site or an unencrypted client. |
| **Stimulus** | Submits an unsafe HTTP request (e.g., `POST` to transfer, logout, or admin actions) with a missing, malformed, or mismatched anti-CSRF token, or sends a request over plain HTTP. |
| **Environment** | Normal operation. |
| **Artifact** | Request preprocessing pipeline and CSRF validation guard. |
| **Response** | Non-HTTPS requests are rejected immediately. Before any route or role handler executes, unsafe HTTP requests are checked for a valid, session-bound CSRF token using constant-time comparison. Invalid or missing tokens are rejected and audited. |
| **Response Measure** | 100% of non-HTTPS requests are rejected with HTTP `400`. 100% of unsafe requests without a valid session-bound CSRF token are rejected with HTTP `403` with zero banking state changes executed. |
