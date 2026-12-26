ALTER TABLE domains
    DROP CONSTRAINT domains_only_a_verified_claim_is_contested,
    DROP COLUMN contested_until,
    DROP COLUMN txt_missing_since,
    DROP COLUMN txt_checked_at;

-- An enum value cannot be dropped, so the type is rebuilt without it. A
-- superseded claim routes no mail and neither does a failed one.
UPDATE domains SET verification_status = 'failed' WHERE verification_status = 'superseded';
DROP INDEX idx_domains_one_verified;
ALTER TABLE domains ALTER COLUMN verification_status DROP DEFAULT;
ALTER TYPE domain_verification_status RENAME TO domain_verification_status_old;
CREATE TYPE domain_verification_status AS ENUM ('pending', 'verified', 'failed');
ALTER TABLE domains ALTER COLUMN verification_status TYPE domain_verification_status
    USING verification_status::text::domain_verification_status;
ALTER TABLE domains ALTER COLUMN verification_status SET DEFAULT 'pending';
DROP TYPE domain_verification_status_old;
CREATE UNIQUE INDEX idx_domains_one_verified ON domains (domain)
    WHERE verification_status = 'verified';
