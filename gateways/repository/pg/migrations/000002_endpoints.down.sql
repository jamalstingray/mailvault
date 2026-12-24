-- Restoring the floor would fail against any address left with zero
-- destinations, so those rows must go first. There is no placeholder
-- destination to invent for them, so deleting is the only correct choice:
-- they were endpoint-only addresses, and this migration is removing
-- endpoints.
DELETE FROM addresses WHERE cardinality(destinations) = 0;

ALTER TABLE addresses DROP CONSTRAINT addresses_destinations_bounds;
ALTER TABLE addresses ADD  CONSTRAINT addresses_destinations_bounds
    CHECK (cardinality(destinations) BETWEEN 1 AND 10);

DROP TABLE address_endpoints;
DROP TABLE endpoints;
DROP TYPE endpoint_format;
DROP TYPE endpoint_state;
