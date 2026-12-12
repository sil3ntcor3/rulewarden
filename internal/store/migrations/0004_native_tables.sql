-- Native nftables tables (a VPN client's table, firewalld, ...) that filter independently of
-- iptables. native_tables is the baseline: the stateless text of each table at the last scan.
-- native_changes records tables added, removed or changed since; the newest 200 are kept.
CREATE TABLE native_tables (
    family       TEXT NOT NULL,
    name         TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    text         TEXT NOT NULL,
    first_seen   TEXT NOT NULL,
    last_changed TEXT NOT NULL,
    PRIMARY KEY (family, name)
);
CREATE TABLE native_changes (
    id          INTEGER PRIMARY KEY,
    detected_at TEXT NOT NULL,
    family      TEXT NOT NULL,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('added', 'removed', 'changed')),
    diff_text   TEXT NOT NULL DEFAULT ''
);
