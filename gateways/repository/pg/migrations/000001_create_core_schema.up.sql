CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE domain_verification_status AS ENUM ('pending', 'verified', 'failed');

CREATE TABLE users (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email      VARCHAR(255) UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         VARCHAR(100) NOT NULL,
    -- hex(SHA-256(key)). Keys are 256-bit random; a slow hash buys nothing.
    hash         TEXT UNIQUE NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX idx_api_keys_user ON api_keys (user_id);

CREATE TABLE domains (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Deliberately NOT globally unique. A global UNIQUE(domain) on an
    -- open-registration server is a squatting primitive: the first account to
    -- claim "example.com" — verified or not — locks its real owner out
    -- forever, and the API answers 409 whether or not the squatter ever
    -- proved anything. Uniqueness is therefore split in two below: per user
    -- for a claim, globally only among domains that have actually passed DNS
    -- verification.
    domain              VARCHAR(255) NOT NULL,
    verification_status domain_verification_status NOT NULL DEFAULT 'pending',
    verification_token  VARCHAR(64) NOT NULL,
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The same user re-adding a domain they already claimed is a duplicate,
    -- not a second claim.
    UNIQUE (user_id, domain)
);
CREATE INDEX idx_domains_user ON domains (user_id);
-- At most one account may hold a *verified* claim on a domain at a time. Any
-- number may hold pending or failed claims, which route no mail. This is the
-- constraint that actually decides who receives mail, and DNS ownership is
-- what wins it.
CREATE UNIQUE INDEX idx_domains_one_verified ON domains (domain)
    WHERE verification_status = 'verified';

CREATE TABLE addresses (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id    UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    -- NULL is the domain's catch-all. UNIQUE (domain_id, local_part) does not
    -- constrain NULLs, hence the partial index below.
    local_part   VARCHAR(255),
    destinations TEXT[] NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (domain_id, local_part),
    CONSTRAINT addresses_destinations_bounds CHECK (cardinality(destinations) BETWEEN 1 AND 10)
);
CREATE UNIQUE INDEX idx_addresses_one_catch_all ON addresses (domain_id) WHERE local_part IS NULL;
