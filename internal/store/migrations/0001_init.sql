-- 0001_init: initial rulewarden schema (docs/architecture.md §4.2).
--
-- Conventions:
--   * Times are TEXT in UTC, fixed width "YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ", so they sort and
--     compare correctly as strings.
--   * Booleans are INTEGER 0/1.
--   * JSON documents are TEXT.

CREATE TABLE users (
    id                    INTEGER PRIMARY KEY,
    username              TEXT    NOT NULL COLLATE NOCASE UNIQUE,
    password_hash         TEXT    NOT NULL,
    role                  TEXT    NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    totp_secret_enc       BLOB,
    totp_pending_enc      BLOB,
    totp_enabled          INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    totp_last_step        INTEGER NOT NULL DEFAULT 0,
    require_2fa           INTEGER NOT NULL DEFAULT 0 CHECK (require_2fa IN (0, 1)),
    must_change_password  INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    failed_logins         INTEGER NOT NULL DEFAULT 0,
    lockout_count         INTEGER NOT NULL DEFAULT 0,
    locked_until          TEXT,
    disabled              INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    last_login_at         TEXT,
    created_at            TEXT    NOT NULL,
    updated_at            TEXT    NOT NULL
);

CREATE TABLE sessions (
    id_hash     BLOB    PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    mfa_passed  INTEGER NOT NULL DEFAULT 0 CHECK (mfa_passed IN (0, 1)),
    ip          TEXT    NOT NULL DEFAULT '',
    user_agent  TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    NOT NULL,
    last_seen   TEXT    NOT NULL,
    expires_at  TEXT    NOT NULL,
    reauth_at   TEXT
) WITHOUT ROWID;
CREATE INDEX sessions_user_id ON sessions (user_id);
CREATE INDEX sessions_expires_at ON sessions (expires_at);

CREATE TABLE recovery_codes (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    used_at    TEXT
);
CREATE INDEX recovery_codes_user_id ON recovery_codes (user_id);

CREATE TABLE versions (
    id              INTEGER PRIMARY KEY,
    parent_id       INTEGER REFERENCES versions (id),
    kind            TEXT    NOT NULL CHECK (kind IN ('bootstrap', 'apply', 'revert', 'adopt', 'import', 'drift-adopt')),
    status          TEXT    NOT NULL CHECK (status IN ('pending', 'confirmed', 'rolled_back', 'failed')),
    change_set      TEXT    NOT NULL,
    snapshot_text   TEXT    NOT NULL DEFAULT '',
    diff_text       TEXT    NOT NULL DEFAULT '',
    owners_touched  TEXT    NOT NULL DEFAULT '[]',
    comment         TEXT    NOT NULL DEFAULT '',
    author_id       INTEGER REFERENCES users (id) ON DELETE RESTRICT,
    created_at      TEXT    NOT NULL
);
CREATE INDEX versions_author_id ON versions (author_id);
CREATE INDEX versions_created_at ON versions (created_at);

CREATE TABLE drafts (
    id               INTEGER PRIMARY KEY,
    user_id          INTEGER NOT NULL UNIQUE REFERENCES users (id) ON DELETE CASCADE,
    base_version_id  INTEGER REFERENCES versions (id) ON DELETE SET NULL,
    change_set       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);

CREATE TABLE applies (
    apply_id          TEXT    PRIMARY KEY,
    version_id        INTEGER NOT NULL REFERENCES versions (id),
    requested_by      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    rollback_seconds  INTEGER NOT NULL CHECK (rollback_seconds BETWEEN 15 AND 600),
    requested_at      TEXT    NOT NULL,
    deadline          TEXT    NOT NULL,
    confirmed_at      TEXT,
    confirmed_by      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    rolled_back_at    TEXT,
    outcome           TEXT    NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'confirmed', 'rolled_back', 'failed')),
    reason            TEXT    NOT NULL DEFAULT ''
) WITHOUT ROWID;
CREATE INDEX applies_version_id ON applies (version_id);
CREATE INDEX applies_outcome ON applies (outcome);

CREATE TABLE templates (
    id             INTEGER PRIMARY KEY,
    name           TEXT    NOT NULL UNIQUE,
    description    TEXT    NOT NULL DEFAULT '',
    builtin        INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0, 1)),
    params_schema  TEXT    NOT NULL DEFAULT '{}',
    rules          TEXT    NOT NULL DEFAULT '[]',
    created_by     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at     TEXT    NOT NULL,
    updated_at     TEXT    NOT NULL
);

-- actor_id deliberately has no foreign key: audit rows are hash-chained and must never be
-- rewritten by ON DELETE actions. actor_name keeps the name at the time of the event.
CREATE TABLE audit_events (
    id          INTEGER PRIMARY KEY,
    ts          TEXT    NOT NULL,
    actor_id    INTEGER,
    actor_name  TEXT    NOT NULL DEFAULT '',
    actor_ip    TEXT    NOT NULL DEFAULT '',
    session     TEXT    NOT NULL DEFAULT '',
    type        TEXT    NOT NULL,
    target      TEXT    NOT NULL DEFAULT '',
    details     TEXT    NOT NULL DEFAULT '{}',
    prev_hash   BLOB    NOT NULL,
    hash        BLOB    NOT NULL UNIQUE
);
CREATE INDEX audit_events_ts ON audit_events (ts);
CREATE INDEX audit_events_type ON audit_events (type);
CREATE INDEX audit_events_actor_id ON audit_events (actor_id);

CREATE TABLE drift_events (
    id           INTEGER PRIMARY KEY,
    detected_at  TEXT    NOT NULL,
    scope        TEXT    NOT NULL,
    diff_text    TEXT    NOT NULL DEFAULT '',
    resolution   TEXT    NOT NULL DEFAULT 'open' CHECK (resolution IN ('open', 'adopted', 'discarded', 'repaired', 'ignored')),
    resolved_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    resolved_at  TEXT,
    version_id   INTEGER REFERENCES versions (id)
);
CREATE INDEX drift_events_resolution ON drift_events (resolution);

CREATE TABLE settings (
    key         TEXT    PRIMARY KEY,
    value       TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    updated_by  INTEGER REFERENCES users (id) ON DELETE SET NULL
) WITHOUT ROWID;

CREATE TABLE setup_tokens (
    id          INTEGER PRIMARY KEY,
    token_hash  BLOB    NOT NULL UNIQUE,
    created_at  TEXT    NOT NULL,
    expires_at  TEXT    NOT NULL,
    used_at     TEXT
);
