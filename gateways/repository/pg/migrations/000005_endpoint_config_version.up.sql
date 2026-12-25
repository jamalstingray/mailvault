-- Counts edits to an endpoint's configuration (url, key, encryption, format),
-- so a client can say which version its edit was based on and be refused if
-- someone else edited first.
--
-- It is deliberately not updated_at, and not bumped by anything but an edit:
-- the health columns are rewritten on every delivery and state changes when
-- a handshake completes, and neither is something the owner set. A version
-- that moved with them would report conflicts nobody caused.
ALTER TABLE endpoints ADD COLUMN config_version BIGINT NOT NULL DEFAULT 1;
