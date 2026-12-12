-- Tool-owned edits (Docker, ufw, ...) that a confirmed apply made, kept so a later scan can
-- notice when the tool undid them. Rows start 'pending' while the apply is unconfirmed.
-- The *_text columns hold canonical rules, one per line. A newer confirmed version that takes
-- over or undoes some of an edit's rules reduces its added_text and removed_text (and
-- after_text with them); an edit left with nothing is 'superseded'.
CREATE TABLE tool_edits (
    id             INTEGER PRIMARY KEY,
    version_id     INTEGER NOT NULL REFERENCES versions (id),
    owner          TEXT    NOT NULL,
    tbl            TEXT    NOT NULL,
    chain          TEXT    NOT NULL,
    before_text    TEXT    NOT NULL DEFAULT '',
    after_text     TEXT    NOT NULL DEFAULT '',
    added_text     TEXT    NOT NULL DEFAULT '',
    removed_text   TEXT    NOT NULL DEFAULT '',
    deleted        INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)), -- the edit deleted the chain
    status         TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'watching', 'overwritten', 'dismissed', 'superseded')),
    drift_event_id INTEGER REFERENCES drift_events (id),
    created_at     TEXT    NOT NULL,
    updated_at     TEXT    NOT NULL
);
CREATE INDEX tool_edits_status ON tool_edits (status);
CREATE INDEX tool_edits_key ON tool_edits (owner, tbl, chain);
CREATE INDEX tool_edits_version ON tool_edits (version_id);
