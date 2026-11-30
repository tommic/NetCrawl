-- Ports marked as OK per host: opening and closing them is logged but not
-- notified.
ALTER TABLE hosts ADD COLUMN quiet_ports INTEGER[] NOT NULL DEFAULT '{}';
ALTER TABLE events ADD COLUMN quiet BOOLEAN NOT NULL DEFAULT false;
DROP INDEX events_pending;
CREATE INDEX events_pending ON events (at, id) WHERE notified_at IS NULL AND NOT baseline AND NOT quiet;
