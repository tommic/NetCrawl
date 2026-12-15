-- Per network: how long a scan waits for a port to answer. Existing
-- networks keep the former fixed value of 500 ms.
ALTER TABLE networks ADD COLUMN port_timeout_ms INTEGER NOT NULL DEFAULT 500;
