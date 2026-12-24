DROP INDEX idx_addresses_inbox;
ALTER TABLE addresses DROP COLUMN inbox_id;

DROP TABLE inbox_messages;
DROP TABLE inboxes;
