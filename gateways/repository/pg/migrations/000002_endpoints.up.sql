CREATE TYPE endpoint_state  AS ENUM ('pending', 'verified');
CREATE TYPE endpoint_format AS ENUM ('raw', 'json');

CREATE TABLE endpoints (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name           VARCHAR(64) NOT NULL,
    url            TEXT NOT NULL,
    -- The endpoint's age recipient, "age1...". NULL only when encryption is
    -- explicitly disabled; the column and the flag are kept separate so that
    -- "no key configured" and "key deliberately absent" cannot be confused
    -- for one another, which is what endpoints_key_present enforces.
    age_recipient  TEXT,
    encrypt        BOOLEAN NOT NULL DEFAULT true,
    format         endpoint_format NOT NULL DEFAULT 'json',

    state          endpoint_state NOT NULL DEFAULT 'pending',
    verify_token   VARCHAR(64) NOT NULL,
    verified_at    TIMESTAMPTZ,

    -- Health is observed and surfaced, never acted on: nothing here ever
    -- disables an endpoint automatically. Disabling stops mail without
    -- telling anyone; a persistently failing endpoint keeps returning 451
    -- until the sending MTA bounces, which the sender can see.
    consecutive_failures INT NOT NULL DEFAULT 0,
    last_success_at      TIMESTAMPTZ,
    last_failure_at      TIMESTAMPTZ,
    -- A short operator-facing reason: a status code or a transport error
    -- class. NEVER a response body, which is attacker-influenced.
    last_error           VARCHAR(200),

    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (user_id, name),
    CONSTRAINT endpoints_key_present
        CHECK (encrypt = false OR age_recipient IS NOT NULL)
);
CREATE INDEX idx_endpoints_user ON endpoints (user_id);

CREATE TABLE address_endpoints (
    address_id  UUID NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
    endpoint_id UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (address_id, endpoint_id)
);
CREATE INDEX idx_address_endpoints_endpoint ON address_endpoints (endpoint_id);

-- An address that delivers only to an endpoint has no destinations, so the
-- floor drops from one to zero.
--
-- READ THIS BEFORE CHANGING IT. The real invariant is "an address must have
-- at least one sink", and that spans two tables, so it cannot be a CHECK. It
-- now lives in domain/routing (ErrNoSinks) instead. This is a deliberate
-- weakening: a bug in the use case can now write a row this schema accepts
-- and the router cannot deliver to. If you are adding a write path to
-- addresses, that invariant is yours to uphold.
ALTER TABLE addresses DROP CONSTRAINT addresses_destinations_bounds;
ALTER TABLE addresses ADD  CONSTRAINT addresses_destinations_bounds
    CHECK (cardinality(destinations) BETWEEN 0 AND 10);
