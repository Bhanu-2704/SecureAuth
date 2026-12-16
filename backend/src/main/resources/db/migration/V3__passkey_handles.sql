ALTER TABLE secureauth.users ADD COLUMN user_handle uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;
ALTER TABLE secureauth.credentials ADD COLUMN version bigint NOT NULL DEFAULT 0;
