ALTER TABLE secureauth.authorizations
    ADD COLUMN risk_score smallint CHECK (risk_score BETWEEN 0 AND 100),
    ADD COLUMN valid_until timestamptz;

CREATE TABLE secureauth.audit_events (
    sequence_number bigint PRIMARY KEY CHECK (sequence_number > 0),
    id uuid UNIQUE NOT NULL,
    event_type varchar(64) NOT NULL,
    user_id uuid,
    created_at timestamptz NOT NULL,
    outcome varchar(24) NOT NULL,
    metadata text NOT NULL,
    previous_hash varchar(64) NOT NULL,
    current_hash varchar(64) NOT NULL
);
CREATE INDEX audit_user_sequence ON secureauth.audit_events(user_id,sequence_number);
CREATE TABLE secureauth.audit_head (
    singleton boolean PRIMARY KEY CHECK (singleton),
    last_sequence bigint NOT NULL,
    last_hash varchar(64) NOT NULL
);
INSERT INTO secureauth.audit_head VALUES (true, 0, repeat('0',64));
