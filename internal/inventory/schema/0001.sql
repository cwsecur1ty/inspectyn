-- Inventory schema, version 1. Never edit a version that has shipped: add
-- 0002.sql instead. Times are UTC text of one fixed width, so they sort.

CREATE TABLE runs (
  id                  INTEGER PRIMARY KEY,
  kind                TEXT NOT NULL CHECK (kind IN ('import', 'discover', 'sweep', 'manual')),
  started_at          TEXT NOT NULL CHECK (julianday(started_at) IS NOT NULL),
  finished_at         TEXT CHECK (finished_at IS NULL OR julianday(finished_at) IS NOT NULL),
  complete            INTEGER NOT NULL CHECK (complete IN (0, 1)),
  tool_version        TEXT NOT NULL,
  report_kind         TEXT,
  report_tool_version TEXT,
  report_generated_at TEXT,
  report_sha256       TEXT
) STRICT;

-- The last number given out for each type, so an ID is never used twice.
CREATE TABLE sequences (
  type TEXT PRIMARY KEY,
  last INTEGER NOT NULL
) STRICT;

CREATE TABLE objects (
  id          TEXT PRIMARY KEY,
  type        TEXT NOT NULL CHECK (type IN ('apex', 'host', 'address', 'netblock', 'asn', 'certificate', 'technology', 'vulnerability', 'provider', 'origin')),
  key         TEXT NOT NULL CHECK (key <> ''),
  state       TEXT CHECK (state IN ('candidate', 'approved', 'ignored', 'gone')),
  approval_id INTEGER REFERENCES approvals (id), -- the approval last used
  first_seen  TEXT NOT NULL CHECK (julianday(first_seen) IS NOT NULL),
  last_seen   TEXT NOT NULL CHECK (julianday(last_seen) IS NOT NULL),
  run_id      INTEGER NOT NULL REFERENCES runs (id),
  UNIQUE (type, key),
  -- Only these three are ever approved, so only they have a state.
  CHECK ((state IS NOT NULL) = (type IN ('apex', 'host', 'netblock')))
) STRICT;

CREATE TABLE links (
  id         INTEGER PRIMARY KEY,
  from_id    TEXT NOT NULL REFERENCES objects (id),
  to_id      TEXT NOT NULL REFERENCES objects (id),
  relation   TEXT NOT NULL CHECK (relation <> ''),
  -- For affected-by: the link to the technology that led to the vulnerability.
  via        INTEGER REFERENCES links (id),
  first_seen TEXT NOT NULL CHECK (julianday(first_seen) IS NOT NULL),
  last_seen  TEXT NOT NULL CHECK (julianday(last_seen) IS NOT NULL),
  run_id     INTEGER NOT NULL REFERENCES runs (id),
  CHECK (from_id <> to_id)
) STRICT;
CREATE UNIQUE INDEX link_identity ON links (from_id, to_id, relation, ifnull(via, 0));

CREATE TABLE properties (
  id              INTEGER PRIMARY KEY,
  object_id       TEXT REFERENCES objects (id),
  link_id         INTEGER REFERENCES links (id),
  name            TEXT NOT NULL CHECK (name <> ''),
  value           TEXT NOT NULL,
  source          TEXT NOT NULL CHECK (source IN ('ct', 'dns', 'rdap', 'sweep', 'intel', 'rule', 'manual')),
  first_confirmed TEXT NOT NULL CHECK (julianday(first_confirmed) IS NOT NULL),
  last_confirmed  TEXT NOT NULL CHECK (julianday(last_confirmed) IS NOT NULL),
  run_id          INTEGER NOT NULL REFERENCES runs (id),
  CHECK ((object_id IS NULL) <> (link_id IS NULL))
) STRICT;
CREATE UNIQUE INDEX property_identity ON properties (ifnull(object_id, ''), ifnull(link_id, 0), name, value, source);

-- Sources may disagree; every value is kept. The current one was entered by
-- hand or, failing that, confirmed most recently.
CREATE VIEW current_properties AS
SELECT id, object_id, link_id, name, value, source, first_confirmed, last_confirmed, run_id
FROM (
  SELECT *, row_number() OVER (
    PARTITION BY object_id, link_id, name
    ORDER BY source = 'manual' DESC, last_confirmed DESC, id DESC
  ) AS place
  FROM properties
)
WHERE place = 1;

-- Who decided, when and why. "rule" names the rule when one decided, and is
-- null for a person.
CREATE TABLE approvals (
  id        INTEGER PRIMARY KEY,
  object_id TEXT NOT NULL REFERENCES objects (id),
  action    TEXT NOT NULL CHECK (action IN ('approve', 'ignore', 'revoke')),
  who       TEXT NOT NULL CHECK (trim(who, char(9, 10, 13, 32)) <> ''),
  at        TEXT NOT NULL CHECK (at GLOB '????-??-??T??:??:??.???Z' AND julianday(at) IS NOT NULL),
  why       TEXT NOT NULL CHECK (trim(why, char(9, 10, 13, 32)) <> ''),
  rule      TEXT CHECK (rule <> '')
) STRICT;

CREATE TRIGGER approvals_are_kept BEFORE DELETE ON approvals
BEGIN
  SELECT raise(ABORT, 'approval history cannot be deleted');
END;

CREATE TRIGGER approvals_are_final BEFORE UPDATE ON approvals
BEGIN
  SELECT raise(ABORT, 'approval history cannot be changed');
END;

CREATE TRIGGER objects_start_unapproved BEFORE INSERT ON objects
WHEN NEW.state <> 'candidate' OR NEW.approval_id IS NOT NULL
BEGIN
  SELECT raise(ABORT, 'a new object must be a candidate');
END;

-- The only way into "approved" is an approval of this object that has not been
-- used before, so an old one cannot revive a host that was later revoked.
CREATE TRIGGER approved_needs_an_approval BEFORE UPDATE ON objects
WHEN NEW.state = 'approved'
  AND (OLD.state <> 'approved' OR NEW.approval_id IS NOT OLD.approval_id)
  AND NOT EXISTS (
    SELECT 1 FROM approvals
    WHERE id = NEW.approval_id AND object_id = NEW.id AND action = 'approve'
      AND id > ifnull(OLD.approval_id, 0)
      AND id = (SELECT max(id) FROM approvals WHERE object_id = NEW.id)
  )
BEGIN
  SELECT raise(ABORT, 'an approval must record who, when and why');
END;
