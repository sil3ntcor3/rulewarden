-- Drift that disappears without anyone acting on it (the change was undone by hand, or an
-- apply restored the chain) is resolved as 'cleared'. SQLite can't alter a CHECK
-- constraint, so the table is rebuilt. Nothing references drift_events when this runs; from
-- 0003 on tool_edits.drift_event_id does, so a later rebuild of this table must keep those
-- rows valid (foreign keys are on).
CREATE TABLE drift_events_new (
    id           INTEGER PRIMARY KEY,
    detected_at  TEXT    NOT NULL,
    scope        TEXT    NOT NULL,
    diff_text    TEXT    NOT NULL DEFAULT '',
    resolution   TEXT    NOT NULL DEFAULT 'open' CHECK (resolution IN ('open', 'adopted', 'discarded', 'repaired', 'ignored', 'cleared')),
    resolved_by  INTEGER REFERENCES users (id) ON DELETE SET NULL,
    resolved_at  TEXT,
    version_id   INTEGER REFERENCES versions (id)
);
INSERT INTO drift_events_new SELECT id, detected_at, scope, diff_text, resolution, resolved_by, resolved_at, version_id FROM drift_events;
DROP TABLE drift_events;
ALTER TABLE drift_events_new RENAME TO drift_events;
CREATE INDEX drift_events_resolution ON drift_events (resolution);
