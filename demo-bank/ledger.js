import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';

export function fail(status, message) {
  throw Object.assign(new Error(message), { status });
}

export class Ledger {
  constructor(file) {
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA journal_mode=WAL;
      PRAGMA busy_timeout=3000;
      CREATE TABLE IF NOT EXISTS accounts (
        owner TEXT PRIMARY KEY, balance INTEGER NOT NULL DEFAULT 5000000 CHECK(balance>=0)
      );
      CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(owner),
        payment TEXT NOT NULL, digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('PENDING','PROCESSING','PAID','REJECTED','REVIEW')),
        paid_at TEXT
      );
      CREATE INDEX IF NOT EXISTS history ON transfers(owner);
      CREATE UNIQUE INDEX IF NOT EXISTS one_processing ON transfers(owner) WHERE state IN ('PROCESSING','REVIEW');
    `);
  }

  account(owner) {
    this.db.prepare('INSERT OR IGNORE INTO accounts(owner) VALUES (?)').run(owner);
    return this.db.prepare('SELECT balance FROM accounts WHERE owner=?').get(owner).balance;
  }

  history(owner, offset = 0) {
    return this.db.prepare('SELECT * FROM transfers WHERE owner=? ORDER BY rowid DESC LIMIT 20 OFFSET ?')
      .all(owner, offset).map(row => {
        const payment = JSON.parse(row.payment);
        const expired = row.state === 'PENDING' && Date.parse(payment.expiresAt) <= Date.now();
        return { payment, status: expired ? 'EXPIRED' : row.state, paidAt: row.paid_at };
      });
  }

  save(owner, draft, view) {
    const p = view.payment;
    if (view.status !== 'PENDING' || p.clientId !== 'abc-bank' || p.userId !== owner ||
        p.amountMinor !== draft.amountMinor || p.recipient !== draft.recipient || p.currency !== 'INR') {
      fail(409, 'Payment details do not match.');
    }
    this.db.prepare("INSERT INTO transfers(id,owner,payment,digest,state) VALUES(?,?,?,?,'PENDING')")
      .run(p.id, owner, JSON.stringify(p), view.transactionHash);
  }

  pending(owner, id) {
    const row = this.db.prepare('SELECT * FROM transfers WHERE id=? AND owner=?').get(id, owner);
    if (!row) fail(404, 'Transfer not found.');
    if (row.state !== 'PENDING') fail(409, 'Transfer already handled or awaiting review.');
    return { payment: JSON.parse(row.payment), digest: row.digest };
  }

  reject(owner, id) {
    this.db.prepare("UPDATE transfers SET state='REJECTED' WHERE id=? AND owner=? AND state='PENDING'").run(id, owner);
  }

  atomic(work) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      work();
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  async settle(owner, id, consume) {
    const { payment, digest } = this.pending(owner, id);
    this.atomic(() => {
      if (this.account(owner) < payment.amountMinor) fail(409, 'Insufficient simulated balance.');
      if (this.db.prepare("SELECT 1 FROM transfers WHERE owner=? AND state IN ('PROCESSING','REVIEW')").get(owner)) {
        fail(409, 'Another transfer is processing or awaiting review.');
      }
      const claim = this.db.prepare("UPDATE transfers SET state='PROCESSING' WHERE id=? AND state='PENDING'").run(id);
      if (!claim.changes) fail(409, 'Transfer already claimed.');
    });
    try {
      const receipt = await consume(payment);
      if (!receipt || receipt.status !== 'CONSUMED' || receipt.transactionHash !== digest ||
          !isDeepStrictEqual(receipt.payment, payment)) fail(502, 'Unconfirmed receipt.');
      this.atomic(() => {
        const paid = this.db.prepare("UPDATE transfers SET state='PAID',paid_at=? WHERE id=? AND state='PROCESSING'")
          .run(new Date().toISOString(), id);
        if (!paid.changes) fail(409, 'Already processed.');
        this.db.prepare('UPDATE accounts SET balance=balance-? WHERE owner=?').run(payment.amountMinor, owner);
      });
    } catch (error) {
      // A lost response may mean consumption committed. Never auto-retry an ambiguous outcome.
      const state = error.definitive ? 'PENDING' : 'REVIEW';
      this.db.prepare("UPDATE transfers SET state=? WHERE id=? AND state='PROCESSING'").run(state, id);
      throw error;
    }
    return { status: 'PAID', id, balance: this.account(owner) };
  }
}
