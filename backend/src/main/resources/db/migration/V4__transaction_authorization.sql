CREATE TABLE secureauth.transactions (
    id uuid PRIMARY KEY,
    client_id text NOT NULL,
    user_id uuid NOT NULL REFERENCES secureauth.users(id),
    recipient text NOT NULL,
    amount_minor bigint NOT NULL CHECK (amount_minor > 0),
    currency varchar(3) NOT NULL,
    transaction_hash varchar(64) NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','AUTHORIZED','REJECTED','EXPIRED','CONSUMED')),
    UNIQUE (id, user_id, transaction_hash)
);

ALTER TABLE secureauth.credentials ADD UNIQUE (id, user_id);
CREATE TABLE secureauth.authorizations (
    id uuid PRIMARY KEY,
    transaction_id uuid NOT NULL UNIQUE,
    user_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    transaction_hash varchar(64) NOT NULL,
    authorized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    consumed_at timestamptz,
    FOREIGN KEY (transaction_id,user_id,transaction_hash)
        REFERENCES secureauth.transactions(id,user_id,transaction_hash),
    FOREIGN KEY (credential_id,user_id) REFERENCES secureauth.credentials(id,user_id)
);

CREATE FUNCTION secureauth.guard_transaction() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'status') IS DISTINCT FROM (to_jsonb(OLD) - 'status') THEN
        RAISE EXCEPTION 'Transaction details are immutable';
    END IF;
    IF NOT ((OLD.status = 'PENDING' AND NEW.status IN ('AUTHORIZED','REJECTED','EXPIRED'))
         OR (OLD.status = 'AUTHORIZED' AND NEW.status IN ('CONSUMED','EXPIRED'))) THEN
        RAISE EXCEPTION 'Invalid transaction transition';
    END IF;
    IF NEW.status <> 'EXPIRED' AND OLD.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'Transaction expired';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_transaction BEFORE UPDATE ON secureauth.transactions
    FOR EACH ROW EXECUTE FUNCTION secureauth.guard_transaction();
