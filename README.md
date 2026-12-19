# SecureAuth

SecureAuth shows how to sign in without a password and approve a payment using a passkey. You can try both in the demo bank using your fingerprint, face or device PIN. No real money moves.

## Run locally

You'll need Java 21, Node.js 24 or newer, npm, OpenSSL and Docker with Compose. Start Docker before you begin.

**1. Set up the project once.** Run these commands from the project folder.

```sh
if [ ! -f .env ]; then
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" > .env
  echo "BANK_CONSUME_TOKEN=$(openssl rand -hex 32)" >> .env
fi
npm ci
npm run build
```

**2. Start the databases and backend.** From the project folder, run the following and leave this terminal open.

```sh
docker compose up -d --wait
cd backend
./mvnw spring-boot:run
```

**3. Start the demo bank.** Open a second terminal in the project folder and run `npm start`.

Open [http://localhost:8080/bank](http://localhost:8080/bank) and choose **Register with passkey** to get started.
