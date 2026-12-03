package urn

// schemaSQL is the live urnpool.py schema, verbatim. journal_mode stays at
// sqlite's default (DELETE) through internal/store for rollback compatibility.
const schemaSQL = `
CREATE TABLE IF NOT EXISTS accounts (
    token       TEXT PRIMARY KEY,
    network_id  TEXT NOT NULL DEFAULT '',
    network_name TEXT NOT NULL DEFAULT '',
    quota_max   INTEGER NOT NULL DEFAULT 0,
    quota_left  INTEGER NOT NULL DEFAULT 0,
    quota_reset TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'free',
    assigned_to TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS instances (
    uid           TEXT PRIMARY KEY,
    public_port   INTEGER NOT NULL UNIQUE,
    internal_port INTEGER NOT NULL,
    country       TEXT NOT NULL DEFAULT '',
    proxy         TEXT NOT NULL DEFAULT '',
    tokens        TEXT NOT NULL DEFAULT '[]',
    created_at    REAL NOT NULL DEFAULT 0,
    rotated_at    REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cooldown (
    uid    TEXT NOT NULL,
    target TEXT NOT NULL,
    ip     TEXT,
    prefix INTEGER,
    until  REAL NOT NULL,
    PRIMARY KEY (uid, target)
);`
