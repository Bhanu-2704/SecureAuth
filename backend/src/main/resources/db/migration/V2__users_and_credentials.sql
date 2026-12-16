CREATE TABLE secureauth.users (
    id uuid PRIMARY KEY,
    username varchar(64) NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_.-]{1,64}$'),
    role varchar(16) NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
    status varchar(16) NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at timestamptz NOT NULL
);

CREATE TABLE secureauth.credentials (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES secureauth.users(id),
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    public_key bytea NOT NULL CHECK (octet_length(public_key) > 0),
    signature_count bigint NOT NULL CHECK (signature_count BETWEEN 0 AND 4294967295),
    status varchar(16) NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX credentials_user_idx ON secureauth.credentials(user_id);
