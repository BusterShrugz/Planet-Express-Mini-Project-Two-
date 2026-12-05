
### Request rejection order
|Priority|Check|Rejection condition|HTTP Status |
|-|-|-|-|
| 1| Transport| Request uses plain HTTP instead of HTTPS.| 400|
| 2| CSRF| An HTTPS request using a method other than GET, HEAD, or OPTIONS lacks exactly one valid, session-bound csrf_token form field.| 403|
| 3| Authentication| A request to a protected endpoint has no valid authenticated session.| 401|
| 4| Role| An authenticated user lacks the role required by the endpoint.| 403|
| 5| Ownership| A standard user requests another user’s account or a transfer involving it. Nonexistent accounts receive the same response.| 404|

### Security Requirements
| SR-ID| Source QAS | Security Requirement (SR)|
| ----| ----| ----|
| SR - 1 | QAS - 1|The system shall store every user password exclusively as an Argon2id hash, with no plaintext password stored in the user credential store. |
| SR - 2| QAS - 1|After transport and CSRF validation the system shall reject each login attempt from an IP address with HTTP 429, before credential verification, when that IP address has accumulated at least 5 failed credential-verification attempts during the preceding 300 seconds. |
| SR - 3| QAS - 2|After transport and CSRF validation the system shall reject a session cookie presented to a protected endpoint with HTTP 401 if the session meets any rejection condition in the session table below. |
| SR - 4| QAS - 3|After transport and CSRF validation the system shall reject every request to a protected endpoint that does not contain a valid authenticated session with HTTP 401. |
| SR - 5| QAS - 3|After transport and CSRF validation the system shall reject every request to an admin endpoint from an authenticated user without the admin role with HTTP 403, before executing the requested admin operation. |
| SR - 6| QAS - 3|After transport, CSRF, authentication, and role validation the system shall reject every authenticated standard-user request to view an account or transfer funds to or from an account owned by another user with HTTP 404, before reading or modifying that account’s balance or transaction data. |
| SR - 7| QAS - 4|The system shall reject every HTTPS request using a method other than GET, HEAD, or OPTIONS with HTTP 403, before executing any route or role handler, if its anti-CSRF token is missing, malformed, or does not match the token bound to the requesting session. |
| SR - 8| QAS - 4|The system shall reject every request received over plain HTTP with HTTP 400, before executing any route or role handler. |