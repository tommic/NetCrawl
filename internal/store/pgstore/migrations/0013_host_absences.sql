-- Stretches in which a host missed discovery runs ([{"from","to"}]),
-- for the host timeline. Written by inventory updates.
ALTER TABLE hosts ADD COLUMN absences JSONB NOT NULL DEFAULT '[]';
