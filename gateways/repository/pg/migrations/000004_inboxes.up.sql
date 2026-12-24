-- An inbox stores mail encrypted to a key only its owner holds; we cannot
-- decrypt what we store.
CREATE TABLE inboxes (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name           VARCHAR(64) NOT NULL,
    -- The inbox's age recipient, "age1...". NOT NULL and there is no flag to
    -- disable encryption: a plaintext inbox cannot exist.
    age_recipient  TEXT NOT NULL,
    -- The seq the next message takes. It is a counter rather than
    -- max(seq) + 1 so that deleting the newest message never frees its seq:
    -- a reader's cursor would skip the message that reused it.
    next_seq       BIGINT NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Names are how an owner refers to an inbox, so they are unique per owner.
    UNIQUE (user_id, name),
    -- Refuses anything that is plainly not an age recipient, on any write
    -- path. It checks the shape only; the use case parses the key.
    CONSTRAINT inboxes_age_recipient_shape CHECK (age_recipient ~ '^age1[0-9a-z]+$')
);

CREATE TABLE inbox_messages (
    -- Deleting an inbox deletes its mail.
    inbox_id         UUID NOT NULL REFERENCES inboxes(id) ON DELETE CASCADE,
    -- Strictly increasing per inbox, not gap-free, never reused.
    seq              BIGINT NOT NULL,
    recipient        TEXT NOT NULL,
    received_at      TIMESTAMPTZ NOT NULL,
    size_bytes       INT NOT NULL,
    idempotency_key  CHAR(64) NOT NULL,
    ciphertext       BYTEA NOT NULL,

    PRIMARY KEY (inbox_id, seq),
    -- A retransmitted message is stored once.
    CONSTRAINT inbox_messages_idempotency UNIQUE (inbox_id, idempotency_key),
    -- size_bytes is the length of the ciphertext; it cannot disagree with
    -- what is stored, and an empty message cannot be stored.
    CONSTRAINT inbox_messages_size CHECK (size_bytes > 0 AND size_bytes = octet_length(ciphertext))
);
-- Reading the messages for one address, in seq order.
CREATE INDEX idx_inbox_messages_recipient ON inbox_messages (inbox_id, recipient, seq);
-- Finding expired messages.
CREATE INDEX idx_inbox_messages_received  ON inbox_messages (received_at);

-- An address has at most one inbox. Deleting the inbox detaches it and keeps
-- the address. addresses_catch_all_endpoints_only says nothing about inboxes,
-- so a catch-all may have one: storing sends nothing outbound.
ALTER TABLE addresses ADD COLUMN inbox_id UUID REFERENCES inboxes(id) ON DELETE SET NULL;
CREATE INDEX idx_addresses_inbox ON addresses (inbox_id) WHERE inbox_id IS NOT NULL;
