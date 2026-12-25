-- Counts edits to an address (destinations, endpoints, inbox, enabled), for
-- the same reason endpoints carry one: PUT /v1/addresses/{id} replaces the
-- whole alias, so a client says which version its edit was based on and is
-- refused if someone else edited first.
--
-- Detaching an endpoint or an inbox by deleting it does not advance it: that
-- is an edit to the endpoint or the inbox, and a stale write naming a deleted
-- one is already refused for naming it.
ALTER TABLE addresses ADD COLUMN config_version BIGINT NOT NULL DEFAULT 1;
