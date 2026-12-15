-- Service categories created by administrators, and rules that assign
-- services to a category before the built-in assignment.
CREATE TABLE service_categories (
    id         TEXT        PRIMARY KEY,
    label      TEXT        NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE category_rules (
    id         BIGSERIAL   PRIMARY KEY,
    kind       TEXT        NOT NULL,
    value      TEXT        NOT NULL,
    category   TEXT        NOT NULL,
    created_by TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (kind, value)
);
