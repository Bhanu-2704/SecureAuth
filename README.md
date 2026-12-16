# SecureAuth

SecureAuth uses the browser WebAuthn API and Yubico WebAuthn Server 2.10.1 for passkey registration and sign-in. A fresh passkey assertion authorizes a specific test transaction. SecureAuth never moves money.

## Local setup

Use Java 21, Node.js 24 or newer, npm and Docker Compose with Docker running. From the repository root, generate a password once on a fresh checkout. Keep the same password while reusing the PostgreSQL volume.

```sh
test -f .env || (umask 077 && echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" > .env)
grep -q '^BANK_CONSUME_TOKEN=' .env || echo "BANK_CONSUME_TOKEN=$(openssl rand -hex 32)" >> .env
docker compose up -d --wait
docker compose exec -T postgres psql -U secureauth -d secureauth -tAc "SELECT datname FROM pg_database WHERE datname='secureauth_test'" | grep -qx secureauth_test || docker compose exec -T postgres createdb -U secureauth secureauth_test
npm ci
npm run build
cd backend
./mvnw clean package
java -jar target/secureauth-0.0.1-SNAPSHOT.jar
```

Keep Spring Boot running on loopback port 8082. In a second terminal at the repository root run `npm start`. Open [SecureAuth](http://localhost:8080/), [ABC Bank](http://localhost:8080/bank) or [Administration](http://localhost:8080/admin). The Express service serves the Vite build and proxies the SecureAuth APIs so the browser stays on one origin. Rebuild with `npm run build` after changing React files.

Tests use the separate secureauth_test PostgreSQL database and Redis database 14 with the default Spring profile. Run backend commands from backend/ so Spring reads ../.env. See [.env.example](.env.example) for optional host ports. PostgreSQL uses 15432 and Redis uses 6380. Both bind to loopback. Redis has no password and is intended for trusted local development only.

In another terminal run `curl -i http://localhost:8080/actuator/health`. Expect HTTP 200 and `{"status":"UP"}`. Run `./mvnw test` from backend/ with Compose running to check the migrated PostgreSQL schema, Redis PING and HTTP access rules.

Stop both servers with Ctrl+C and run `docker compose down` from the repository root. The PostgreSQL volume persists.

## Check a real passkey

1. Open [the demo bank](http://localhost:8080/bank) in a current browser supporting WebAuthn JSON conversion. Use exactly this origin. The relying party ID is localhost.
2. Enter a new test username, select **Register with passkey** and approve the device prompt. A discoverable credential and user verification are required.
3. Select **Sign in with passkey**, choose the new credential and approve again. Check the username and registered credential on the account screen. Refresh to verify the session persists.
4. Select **Sign out**, refresh and confirm the signed-out view. To test revocation, sign in again with a disposable account. Revoking its only passkey locks the account permanently. This does not delete the device copy.

The browser stores no application tokens in local storage. Spring Session uses Redis with a 15-minute idle timeout and a new session after authentication. The cookie is HttpOnly and SameSite Strict. This setup is for loopback HTTP only. A hosted deployment needs HTTPS, a configured relying party and origin, secure cookies, and protected Redis. Other applications on localhost share the same relying party ID, so use test accounts only.

### HTTP flow

Under /api/v1, GET auth/csrf provides a token for the X-CSRF-TOKEN header on POST and DELETE. Keep the same session cookie throughout each ceremony. POST auth/register/options with a username or auth/login/options without one. Pass the returned publicKey options through the browser JSON conversion API. POST the resulting credential JSON to auth/register/verify or auth/login/verify. Only login establishes an authenticated session. Refresh the CSRF token after session changes.

GET auth/me and GET credentials require an active owner and credential. DELETE credentials/{id} revokes an owned credential. POST auth/logout invalidates the session. Start over after a rejected prompt or expired challenge. Only one ceremony can be pending per session.

## Identity and challenge services

RegistrationService creates a new USER and first credential in one transaction. Usernames are case-insensitive and allow 1–64 ASCII letters, digits, dots, underscores or hyphens. Credential lookup requires an active owner and an active credential. The server verifies the registration response before creating the account. An existing username cannot be used to add another passkey.

ChallengeService issues 32 random bytes encoded as unpadded Base64URL. Set CHALLENGE_TTL in .env to a positive duration such as 120s and restart the backend. Supply the subject UUID (pending registration or user), ceremony UUID and purpose from trusted server state. Transactions also require the transaction UUID and lowercase SHA-256 hex digest. Redis GETDEL returns the expected challenge once. The caller must still verify the signed response against it.

### Local administrator bootstrap

Only on the local development database, after a verified account exists, run
`docker compose exec postgres psql -U secureauth -d secureauth`.
Inspect the account with `SELECT id, username FROM secureauth.users;` and verify the owner independently. In psql run the following with the exact account UUID. Confirm one row was returned. No admin is seeded automatically.

```sql
UPDATE secureauth.users SET role = 'ADMIN'
WHERE id = 'REPLACE_WITH_VERIFIED_UUID' AND status = 'ACTIVE' AND role = 'USER'
RETURNING id, username, role;
```

## Transaction approval

Sign in at [ABC Bank](http://localhost:8080/bank). New accounts start with ₹50,000 in simulated funds. Enter a recipient ID such as rahul and an amount in rupees such as 1000.00. Select **Review transfer**, confirm the stored details and select **Approve with passkey**. Expect a ₹49,000 balance and a PAID entry. Reject another transfer and confirm the balance stays unchanged. The browser converts decimal text into integer paise. No external payment is made.

The independent Node/Express bank stores its own outgoing transfers and balances in demo-bank/bank.sqlite. Recipients are simulated identifiers without receiving accounts. GET /bank-api/account uses the current SecureAuth identity. Bank writes validate the session and CSRF through POST /api/v1/auth/session-check. POST /bank-api/transfers creates a SecureAuth transaction and records the original snapshot. POST /bank-api/transfers/{id}/execute accepts only the reference and calls the scoped consumption API server-to-server. The bank checks the returned status, hash and all original fields, then atomically records the payment and balance change. POST /bank-api/transfers/{id}/reject declines a pending transfer.

The transaction UUID is the idempotency key. Concurrent execution is serialized per account. An ambiguous consumption result enters REVIEW, and a process crash can leave PROCESSING. Both prevent further settlement until reconciled manually. There is no distributed transaction across SQLite and PostgreSQL. Do not retry a payment by creating a replacement without checking its history.

The API uses /api/v1/transactions. Browser POST requests require the authenticated session and CSRF header described above.

| Method and path suffix | Input and result |
| --- | --- |
| POST on the collection | Send `{"recipient":"rahul","amountMinor":100000,"currency":"INR"}`. Save the returned payment object, transactionHash and status. |
| GET /{id} | Fetch the owner's stored details and state. |
| POST /{id}/challenge | Send the complete, unchanged payment object. Use the returned publicKey with WebAuthn get. |
| POST /{id}/authorize | Send an object containing payment and the browser assertion as JSON in assertion. |
| POST /{id}/reject | Send the unchanged payment to reject a pending request. |
| POST /{id}/consume | Bank server only. Send the complete payment object checked against the bank's original request and an Authorization header with Bearer followed by BANK_CONSUME_TOKEN. Only a successful 200 response permits one execution. |

The local single-client token must be 64 lowercase hex characters. Keep it in the ignored .env file and out of the browser. Missing or malformed configuration disables consumption. A browser session cannot substitute for this credential. A bank must independently verify the owner, reference, recipient, amount and currency and use the transaction ID as an idempotency key. An ambiguous network failure requires reconciliation. Consumption alone cannot guarantee payment delivery.

The server hashes UTF-8 fields joined with a pipe in this order — secureauth-v1, transaction UUID, client ID, user UUID, recipient, decimal integer amount in minor units, currency, creation instant and expiration instant. Identifiers exclude the delimiter. Timestamps use Java Instant formatting at millisecond precision. PostgreSQL rejects updates to these details. The one-use Redis challenge binds the transaction UUID and SHA-256 digest to the user, purpose and a session-held ceremony. Standard WebAuthn does not guarantee the authenticator displays the recipient or amount. This is server-side binding, not certified transaction signing.

Pending requests may become authorized or rejected. Only authorized requests may become consumed. Pending and authorized requests expire at most five minutes after creation. Elevated risk shortens the deadline to at most one minute. Expiry is enforced on every operation and recorded on retrieval. Rejected, expired and consumed states are terminal. An inconsistent or repeated operation returns 409, and an unknown or unowned reference returns 404. Authorization and consumption lock the transaction row and commit their associated records in the same database transaction.

Run `./mvnw -Dtest=TransactionTest test` from backend/ with both stores running. Tests generate ephemeral ES256 keys and signed test assertions for the real Yubico verifier. No test-only authentication route is exposed.

## Risk and rate limiting

The signed-in page displays the login assessment and each new payment decision. The server evaluates risk after verifying a login assertion and before issuing a session. It rechecks payments at creation, challenge issuance and authorization. A new login still requires a verified passkey. No risk tier waives fresh transaction verification.

| Signal | Points |
| --- | ---: |
| Browser and language combination unseen for this account in 30 days | 25 |
| Address differs from the last successful sign-in | 20 |
| At least three failed verifications within a five-minute counter window, by address or account | 30 |
| Amount at least 500000 minor units | 25 |

Edit secureauth.risk in backend/src/main/resources/application.yml to change thresholds and elevated lifetime. Scores below 40 are normal. From 40 to 69 the payment window is capped at 60 seconds. At 70 or above the operation returns HTTP 403 with a score and reasons. Decisions are recalculated on retry as failures expire or context changes. Rejection remains available. Login context changes are retained during that session so signing in cannot immediately erase a payment risk signal.

These are illustrative rules. The browser fingerprint uses hashed User-Agent and Accept-Language strings. It can be spoofed and cannot identify a physical device. The address is the immediate peer, which is loopback locally. Shared networks can affect multiple users. The amount threshold does not perform currency conversion.

Redis uses an atomic Lua increment and expiry per fixed window. Under secureauth.limits the default window is 60 seconds. Login and registration allow 12 and 8 requests respectively per address per endpoint. Challenge issuance shares a ceiling of 20 by address for anonymous users or by account for signed-in users. Transaction creation, challenge, approval and rejection each allow 12 per account. Excess requests return 429 with Retry-After. The bank consumption route retains its separate bearer credential and database single-use checks.

## Audit integrity

Use the documented local administrator promotion only on a verified account. Both endpoints check the current account role, status and active credential on each request.

- GET /api/v1/admin/audit/events?limit=50 returns newest events first. Pass the last sequence as the exclusive before cursor. Maximum page size is 100.
- GET /api/v1/admin/audit/verify returns valid, checked and firstInconsistent. Verification reads a consistent snapshot in batches of 500.

Each append locks a singleton PostgreSQL head row and stores the event and updated head atomically. SHA-256 covers length-prefixed UTF-8 fields in fixed order, including the previous digest, starting with 64 zeroes. The application exposes no audit mutation operations. Successful changes and their audit records share a database transaction. Rejections are logged after rollback. Expired challenges are recorded when presented. Missing ceremonies and repeat conflicts indicate possible replay, not proof of malicious intent.

This chain is tamper-evident. Comparing the final sequence and hash to the stored head detects a missing tail when the head is intact. A privileged database operator can rewrite the chain and head together or restore an older snapshot. Independent protected checkpoints would be needed to detect those changes reliably. The single writer lock also limits throughput.


## Administration and browser verification

After local administrator promotion, open [Administration](http://localhost:8080/admin). The server checks the active credential and current role. Customers without that role return to the bank. No development user is automatically promoted. The overview reads /api/v1/admin/statistics, /users, /credentials and /transactions under the same admin prefix, alongside audit events and integrity verification. Counts cover available records, with login counts beginning when audit logging was enabled. A consumed authorization records SecureAuth’s decision. The bank history is authoritative for the simulated debit.

Run `npm test` for isolated ledger tests. Run `npm run test:browser` after building both applications, with Google Chrome installed and Docker Compose running. The browser test launches separate services on 8180 and 8182, uses the secureauth_test database, Redis database 13 and an in-memory bank ledger. It uses Chrome’s virtual CTAP2 authenticator and real WebAuthn signature verification. It creates a random test customer, checks ordinary-user denial, promotes that test account in the test database for dashboard checks and disables it afterward. Test records remain in the test database. No physical authenticator is exercised by this command.
