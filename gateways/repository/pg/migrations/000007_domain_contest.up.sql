-- What the server keeps about a verified claim's TXT record after the day it
-- was verified, and the contest that opens when another account proves its
-- own record while the holder's is gone.
--
-- A claim that lost its domain that way becomes 'superseded'. It is not
-- 'failed', which is a claim whose record was never found: the account
-- should be able to tell what happened to a domain it used to receive mail
-- for. Neither routes mail, and everything the account built on the claim
-- (addresses, and the inboxes and endpoints they deliver to) stays with the
-- account, on this row.
ALTER TYPE domain_verification_status ADD VALUE IF NOT EXISTS 'superseded';

ALTER TABLE domains
    -- When a lookup of the record last gave an answer, either way.
    ADD COLUMN txt_checked_at    TIMESTAMPTZ,
    -- Since when the answers have not held the record; NULL while it is there.
    -- Kept for the holder to see. It takes nothing away on its own.
    ADD COLUMN txt_missing_since TIMESTAMPTZ,
    -- Set while the claim is contested. No mail is delivered for the domain
    -- until the contest is settled, which cannot happen before this time.
    ADD COLUMN contested_until   TIMESTAMPTZ,
    ADD CONSTRAINT domains_only_a_verified_claim_is_contested
        CHECK (contested_until IS NULL OR verification_status = 'verified');
