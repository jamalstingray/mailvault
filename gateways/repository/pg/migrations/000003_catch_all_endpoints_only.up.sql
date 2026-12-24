-- A catch-all delivers to endpoints only.
--
-- A catch-all accepts every local part anyone invents, and forwarding that to
-- a mailbox relays each guess out of the server's IPs, which destroys its
-- sending reputation. Posting to an endpoint sends nothing outbound, so a
-- catch-all may keep endpoints but no destinations.
--
-- The use case refuses it first (routing.ErrCatchAllDestinations); this is the
-- backstop for any write path that forgets. It fails against existing
-- catch-alls with destinations, which must be replaced with explicit aliases
-- or moved to an endpoint before this runs.
ALTER TABLE addresses ADD CONSTRAINT addresses_catch_all_endpoints_only
    CHECK (local_part IS NOT NULL OR cardinality(destinations) = 0);
