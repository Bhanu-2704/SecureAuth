# Phase 6 — Complete

Plan: start Compose services, build the Java 21 backend, verify both stores and HTTP health.

## Phase 1 complete — 2026-12-16

- Inspected the existing empty Git repository with git status, java -version, mvn -v, uname -m and docker compose version. Java 21, ARM64 and Compose v5.8.1 verified.
- Added backend/pom.xml, Maven Wrapper scripts and properties, business package directories, SecureAuthApplication, SecurityConfig, application.yml, V1 schema migration and FoundationTest. Added docker-compose.yml, .env.example, ignored .env, .gitignore, README.md and this log.
- Started Docker Desktop. Port 5433 was occupied. Changed PostgreSQL to 15432 and reran docker compose up -d --wait. Docker compose ps showed both services healthy.
- Generated the wrapper with mvn org.apache.maven.plugins:maven-wrapper-plugin:3.3.4:wrapper -Dmaven=3.9.11. The initial dependency build had no tests. After implementation, ./mvnw -B -ntp clean package passed all 3 tests with zero failures, errors or skips. Verified current_schema(), Redis PING, aggregate health and denied access to /actuator/env.
- Ran java -jar target/secureauth-0.0.1-SNAPSHOT.jar from backend/. Verified Flyway V1 success via psql and PONG via redis-cli. curl http://127.0.0.1:8080/actuator/health returned HTTP 200 and {"status":"UP"}.
- Local development only. Redis trusts local clients. No outstanding Phase 1 blockers. Phase 2 covers user and credential persistence and single-use challenges.

## Phase 2 complete — 2026-12-16

- Added V2__users_and_credentials.sql, User, Credential, their JPA repositories and RegistrationService. PostgreSQL enforces unique normalized usernames, globally unique credential IDs and ownership. New accounts receive USER. Documented local administrator promotion in README.md.
- Added Challenge, ChallengeContext and ChallengeService. SecureRandom produces 32 bytes. Redis stores the value and TTL together with SET NX. A digest of the expected subject, ceremony, purpose and optional transaction ID/hash scopes the key. GETDEL atomically retrieves and removes it. Updated application.yml and .env.example with CHALLENGE_TTL (120s default).
- Checked docker compose ps. Both stores were healthy. Ran ./mvnw -B -ntp clean package from backend/. All 12 tests passed with no errors, failures or skips. IdentityTest (4) covers ownership, revocation, disabled accounts and uniqueness. ChallengeServiceTest (5) covers generation, replay, unknown IDs, binding mismatches, actual Redis expiry at 500 ms and exactly one winner among 16 simultaneous consumers. FoundationTest (3) passed.
- Restarted java -jar target/secureauth-0.0.1-SNAPSHOT.jar. Verified via psql that V1 and V2 succeeded and no test users remained. curl http://127.0.0.1:8080/actuator/health returned HTTP 200 and {"status":"UP"}.
- No Phase 2 blockers. Registration and challenge services remain internal. Phase 3 must integrate WebAuthn verification and trusted ceremony state before exposing registration and login. No passkey login or administrator account exists yet.

## Phase 3 — Implementation and automated checks, 2026-12-16

- Updated backend/pom.xml for Yubico WebAuthn Server 2.10.1 and Spring Session Redis. Added PasskeyStore, PasskeyService, AuthController, V3__passkey_handles.sql and static index.html, app.js and style.css. Updated user and credential models, repositories, RegistrationService, SecurityConfig, application.yml and README.md.
- Discoverable registration and username-free assertion verification require user verification, localhost RP ID and the exact origin http://localhost:8080. Pending options stay in the Redis session. Yubico verifies the response before atomic consumption. A successful assertion updates the counter and last-used time, then rotates the session. Optimistic locking protects concurrent credential updates.
- Added protected identity and credential endpoints, revocation and logout. CSRF remains enabled. Cookies are HttpOnly and SameSite Strict. Local HTTP only.
- Ran ./mvnw -B -ntp clean package against PostgreSQL and Redis. All 14 tests passed (0 failed, 0 skipped), including PasskeyHttpTest options, malformed responses, anonymous access and CSRF checks. node --check app.js passed.
- Restarted with java -jar target/secureauth-0.0.1-SNAPSHOT.jar. Live curl returned 200 for /, app.js, style.css and health, and 403 for anonymous identity and credential requests. Opened http://localhost:8080/ in Chrome.
- Real device verification passed. The user confirmed signing in through the browser. A PostgreSQL aggregate check showed one registered credential and one with a recorded login (last_used_at). All three Flyway migrations succeeded. Authenticated logout and revocation were not manually verified. No recovery or additional passkey enrollment yet.

## Phase 4 — Complete, 2026-12-16

- Added V4__transaction_authorization.sql, Payment, TransactionService and TransactionController. Fixed-order SHA-256 covers the immutable payment, including the client, owner, timestamps and integer minor units. PostgreSQL enforces state transitions and immutable details. Five-minute expiry is checked on use and materialized on retrieval.
- Updated PasskeyService, SecurityConfig and application.yml. Approval requires a fresh user-verified Yubico assertion, a session-held ceremony and atomic consumption of a Redis challenge bound to the user, transaction and hash. Row locking, conditional writes, a unique authorization and a single database transaction enforce one-time consumption.
- Updated static index.html, app.js, style.css, README.md and .env.example. Generated an ABC Bank consumption-only token in ignored .env. The browser supports creating, reviewing, approving and rejecting test requests. Only the bank endpoint uses bearer authentication instead of browser CSRF.
- Ran ./mvnw -o -ntp compile, node --check src/main/resources/static/app.js and ./mvnw -B -ntp clean package in backend/. Final suite passed 20 tests with zero failures, errors or skips, including 6 TransactionTest cases. ES256 test signatures went through the real Yubico verifier. The HTTP test logged in, rejected a reused login assertion, approved with a fresh signature and rejected browser-only consumption.
- Rejected changed recipient, amount, currency and owner, direct database edits, invalid amounts, injected status, wrong challenge, missing verification, expired and rejected requests, repeated approval and repeated consumption. Exactly 1 of 12 concurrent consumers won. Bank HTTP consumption returned 200 then 409 on replay.
- Restarted java -jar target/secureauth-0.0.1-SNAPSHOT.jar. curl confirmed health UP, approval markup and 403 without a bank token. docker compose exec -T postgres psql confirmed V4 success and no remaining test transactions.
- No physical-device approval was performed for Phase 4. WebAuthn does not guarantee independent display of payment details. This phase authorizes requests only. Phase 5 adds risk and audit controls. Independent bank integration and idempotent simulated payment execution remain for Phase 6.

## Phase 5 — Complete, 2026-12-16

- Added RiskPolicy, RiskService, RequestLimits, RedisCounters, AuditLog, AuditController, SecurityErrors and Flyway V5. Connected authentication, credential revocation, transaction creation, challenge generation, approval, rejection and bank consumption to the relevant controls. Updated SecurityConfig, application.yml, browser UI and README.md.
- Configured normal, elevated and high decisions using browser context, network changes, recent failures and integer minor amounts. Elevated approvals have at most 60 seconds. High-risk operations are denied and audited. Application limits use atomic Redis counters with TTL and HTTP 429. Added authenticated administrator-only audit pagination and full chain verification.
- Created secureauth_test with docker compose exec -T postgres createdb -U secureauth secureauth_test. Added test application-default.properties for that database and Redis DB 14. Added RiskPolicyTest, RateLimitTest and AuditLogTest and expanded TransactionTest. Tampering tests ran only in rolled-back test transactions.
- Ran ./mvnw -o -ntp compile, node --check src/main/resources/static/app.js and ./mvnw -B -ntp clean package. Final result was 28 tests passed, zero failures, errors or skips. Verified elevated expiry, high-risk blocking, rate limits across all four categories, 24 concurrent counter increments and expiry, 24 concurrent audit appends, edited metadata, missing tail, administrator grants and removal, and the signed transaction flow.
- Restarted java -jar target/secureauth-0.0.1-SNAPSHOT.jar. Live curl confirmed health UP, updated payment risk markup and HTTP 403 on both anonymous audit endpoints. psql confirmed V5 success and security event types in the separate test database.
- Limitations: illustrative scores, spoofable browser context, shared-address effects and no external chain checkpoints. No fresh physical-device ceremony performed this phase. Next is Phase 6 demo bank and dashboard.

## Phase 6 — Complete, 2026-12-17

- Replaced the Spring static demo with a React/Vite landing page, ABC Bank and protected administration views under frontend/. Added package.json, package-lock.json, demo-bank/server.js and ledger.js, tests/browser.js and tests/ledger.test.js. Updated README.md and .gitignore.
- Added AdminController, session-check and active identity information. Updated SecurityConfig, application.yml and TransactionTest. Express serves localhost:8080, with the Spring API on loopback port 8082. The bank independently verifies and consumes an authorization before changing simulated funds in its own SQLite ledger. A transaction ID cannot be paid twice.
- Ran npm install, npm run build, npm test and ./mvnw -B -ntp clean package. All 28 Java tests and both ledger tests passed. The ledger tests include 12 concurrent executions, wrong ownership and invalid or unconfirmed receipts.
- Ran npm run test:browser in isolated Chrome against secureauth_test, Redis DB 13 and an in-memory ledger. Fixed an ambiguous navigation selector and the proxy health route. The final run verified registration, sign-in, review, fresh WebAuthn assertion, consumption, ₹50,000 to ₹49,000 debit, duplicate HTTP 409, rejection without another debit, history after reload, mobile width and logout.
- Confirmed ordinary user denial, then promoted only the test user in secureauth_test. Verified the audit chain, registration, passkey, login, approval, rejection and consumption events, plus administrator customer, credential and transaction views. Test account disabled afterward. No development account promoted.
- Started the packaged Java API and npm start. Live health UP, landing and bank 200, anonymous admin page redirected and anonymous bank and admin APIs returned 403. docker compose ps showed both stores healthy.
- Chrome used a virtual CTAP2 authenticator with actual cryptographic verification. No physical-device approval in this run. Outgoing transfers are simulated. Ambiguous settlement or a crash can require manual reconciliation. Phase 7 remains for final testing and submission preparation.
