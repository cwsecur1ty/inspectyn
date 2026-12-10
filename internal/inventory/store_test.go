package inventory

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func open(t *testing.T, path string) *Store {
	t.Helper()
	store, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func newStore(t *testing.T) *Store {
	t.Helper()
	return open(t, filepath.Join(t.TempDir(), "inventory.db"))
}

// rows runs a query and returns each row as its columns joined with "|".
func rows(t *testing.T, store *Store, query string, args ...any) []string {
	t.Helper()
	result, err := store.db.Query(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	columns, _ := result.Columns()
	lines := []string{}
	for result.Next() {
		values, targets := make([]sql.NullString, len(columns)), make([]any, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := result.Scan(targets...); err != nil {
			t.Fatal(err)
		}
		parts := make([]string, len(values))
		for i, value := range values {
			parts[i] = value.String
		}
		lines = append(lines, strings.Join(parts, "|"))
	}
	if err := result.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

func one(t *testing.T, store *Store, query string, args ...any) string {
	t.Helper()
	lines := rows(t, store, query, args...)
	if len(lines) != 1 {
		t.Fatalf("%s: %d rows: %q", query, len(lines), lines)
	}
	return lines[0]
}

func state(t *testing.T, store *Store, id string) string {
	t.Helper()
	return one(t, store, `SELECT state FROM objects WHERE id = ?`, id)
}

func TestOpenCreatesAPrivateFileAtThatExactPath(t *testing.T) {
	// Characters that a file: URI would otherwise read as its own syntax.
	name := "my inventory #1 100%41 & more.db"
	if runtime.GOOS != "windows" {
		name = "what? " + name
	}
	path := filepath.Join(t.TempDir(), "new", "folder", name)
	store := open(t, path)
	if _, err := store.db.Exec(`INSERT INTO runs (kind, started_at, complete, tool_version) VALUES ('manual', '2026-12-10', 1, 'test')`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("database file: %+v %v", info, err)
	}
	// One file at rest, so a copy of it is a complete backup.
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("left behind: %v", entries)
	}
	store = open(t, path)
	if got := one(t, store, `SELECT kind FROM runs`); got != "manual" {
		t.Fatalf("reopened: %q", got)
	}
	for pragma, want := range map[string]string{"foreign_keys": "1", "journal_mode": "delete", "busy_timeout": "5000", "user_version": "1", "application_id": "1229869904"} {
		if got := one(t, store, "PRAGMA "+pragma); got != want {
			t.Errorf("%s = %s, want %s", pragma, got, want)
		}
	}
}

func TestOpenRefusesFilesThatAreNotItsOwn(t *testing.T) {
	dir := t.TempDir()
	database := func(name, script string) string {
		path := filepath.Join(dir, name)
		db, err := sql.Open("sqlite", dataSource(path))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(script); err != nil {
			t.Fatal(err)
		}
		return path
	}
	text := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(text, []byte(strings.Repeat("These are my notes. ", 100)), 0600); err != nil {
		t.Fatal(err)
	}
	newer := filepath.Join(dir, "newer.db")
	store := open(t, newer)
	if _, err := store.db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	store.Close()
	for path, want := range map[string]string{
		text: "not an Inspectyn inventory",
		database("other.db", `CREATE TABLE bookmarks (url TEXT)`):             "not an Inspectyn inventory",
		database("marked.db", `PRAGMA application_id = 7; CREATE TABLE a(b)`): "not an Inspectyn inventory",
		newer: "newer version",
	} {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(context.Background(), path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", filepath.Base(path), err)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Errorf("%s was changed", filepath.Base(path))
		}
	}
	for _, path := range []string{"", dir} {
		if _, err := Open(context.Background(), path); err == nil {
			t.Errorf("opened %q", path)
		}
	}
}

func TestASecondWriterIsToldToWait(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.db")
	first, second := open(t, path), open(t, path)
	if _, err := second.db.Exec(`PRAGMA busy_timeout = 0`); err != nil {
		t.Fatal(err)
	}
	tx, err := first.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Import(context.Background(), render(t, sample()), now); err == nil || !strings.Contains(err.Error(), "in use by another run") {
		t.Fatalf("second writer: %v", err)
	}
	// Opening an inventory that is up to date doesn't wait for the writer.
	open(t, path)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Import(context.Background(), render(t, sample()), now); err != nil {
		t.Fatal(err)
	}
}

// Safety invariant 7: every approval has who, when and why, and the database
// itself rejects one that doesn't.
func TestEveryApprovalRecordsWhoWhenAndWhy(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	if _, err := store.Import(ctx, render(t, sample()), now); err != nil {
		t.Fatal(err)
	}
	host := one(t, store, `SELECT id FROM objects WHERE type = 'host' AND key = 'app.example.com'`)
	apex := one(t, store, `SELECT id FROM objects WHERE type = 'apex' AND key = 'example.com'`)
	address := one(t, store, `SELECT id FROM objects WHERE type = 'address' LIMIT 1`)
	refused := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
		if got := rows(t, store, `SELECT id FROM objects WHERE state <> 'candidate'`); len(got) != 0 {
			t.Fatalf("%s changed the state of %q", name, got)
		}
	}
	good := Decision{ObjectID: host, Action: Approve, Who: "cam", Why: "we run it", At: now}
	for name, change := range map[string]func(*Decision){
		"no who":          func(d *Decision) { d.Who = "" },
		"blank who":       func(d *Decision) { d.Who = " \t\n" },
		"no why":          func(d *Decision) { d.Why = "" },
		"blank why":       func(d *Decision) { d.Why = "  " },
		"rule but no why": func(d *Decision) { d.Why, d.Rule = "", "approve-subdomains" },
		"no when":         func(d *Decision) { d.At = time.Time{} },
		"no object":       func(d *Decision) { d.ObjectID = "" },
		"unknown object":  func(d *Decision) { d.ObjectID = "HST-9999" },
		"unknown action":  func(d *Decision) { d.Action = "approved" },
		"an address":      func(d *Decision) { d.ObjectID = address },
	} {
		decision := good
		change(&decision)
		refused(name, store.Decide(ctx, decision))
	}
	raw := func(query string, args ...any) error { _, err := store.db.Exec(query, args...); return err }
	const insert = `INSERT INTO approvals (object_id, action, who, at, why) VALUES (?, 'approve', ?, ?, ?)`
	refused("SQL: null who", raw(insert, host, nil, "2026-12-10T12:00:00.000Z", "why"))
	refused("SQL: null when", raw(insert, host, "cam", nil, "why"))
	refused("SQL: not a time", raw(insert, host, "cam", "yesterday", "why"))
	refused("SQL: a number for when", raw(insert, host, "cam", "20261210", "why"))
	refused("SQL: not a date", raw(insert, host, "cam", "2026-99-99T12:00:00.000Z", "why"))
	refused("SQL: null why", raw(insert, host, "cam", "2026-12-10T12:00:00.000Z", nil))
	refused("SQL: approved without an approval", raw(`UPDATE objects SET state = 'approved' WHERE id = ?`, host))
	refused("SQL: born approved", raw(`INSERT INTO objects (id, type, key, state, first_seen, last_seen, run_id) VALUES ('HST-5000', 'host', 'new.example.com', 'approved', '2026-12-10', '2026-12-10', 1)`))
	if got := one(t, store, `SELECT count(*) FROM approvals`); got != "0" {
		t.Fatalf("refused decisions left %s approvals", got)
	}

	// Another object's approval doesn't count.
	if err := store.Decide(ctx, Decision{ObjectID: apex, Action: Approve, Who: "cam", Why: "seed", At: now}); err != nil {
		t.Fatal(err)
	}
	if err := raw(`UPDATE objects SET state = 'approved', approval_id = (SELECT max(id) FROM approvals) WHERE id = ?`, host); err == nil {
		t.Fatal("used another object's approval")
	}

	// A complete one works, for a person and for a rule, and is kept.
	if err := store.Decide(ctx, good); err != nil {
		t.Fatal(err)
	}
	if state(t, store, host) != Approved {
		t.Fatal("not approved")
	}
	revoke := good
	revoke.Action, revoke.Why, revoke.At = Revoke, "sold", now.Add(time.Hour)
	if err := store.Decide(ctx, revoke); err != nil || state(t, store, host) != Candidate {
		t.Fatalf("revoke: %v", err)
	}
	// Once revoked, the old approval can't be used again.
	for _, query := range []string{`UPDATE objects SET state = 'approved' WHERE id = ?`,
		`UPDATE objects SET state = 'approved', approval_id = (SELECT min(id) FROM approvals WHERE object_id = objects.id AND action = 'approve') WHERE id = ?`,
		`UPDATE objects SET state = 'approved', approval_id = (SELECT max(id) FROM approvals WHERE object_id = objects.id) WHERE id = ?`} {
		if raw(query, host) == nil || state(t, store, host) != Candidate {
			t.Fatalf("a revoked host came back: %s", query)
		}
	}
	rule := good
	rule.Who, rule.Why, rule.Rule, rule.At = "SYSTEM", "under example.com", "approve-subdomains", now.Add(2*time.Hour)
	if err := store.Decide(ctx, rule); err != nil || state(t, store, host) != Approved {
		t.Fatalf("rule: %v", err)
	}
	for _, query := range []string{`DELETE FROM approvals`, `DELETE FROM approvals WHERE action = 'revoke'`, `UPDATE approvals SET why = 'other'`} {
		if raw(query) == nil {
			t.Fatalf("history changed: %s", query)
		}
	}
	// A host that is gone may have changed hands, so its approval is spent too.
	if err := raw(`UPDATE objects SET state = 'gone' WHERE id = ?`, host); err != nil {
		t.Fatal(err)
	}
	if raw(`UPDATE objects SET state = 'approved' WHERE id = ?`, host) == nil {
		t.Fatal("a gone host came back approved")
	}
	// An approval that was overruled before it was used doesn't count either.
	other := one(t, store, `SELECT id FROM objects WHERE key = 'vpn.example.com'`)
	if err := raw(insert, other, "cam", "2026-12-10T12:00:00.000Z", "why"); err != nil {
		t.Fatal(err)
	}
	if err := raw(`INSERT INTO approvals (object_id, action, who, at, why) VALUES (?, 'ignore', 'cam', '2026-12-10T12:00:01.000Z', 'changed my mind')`, other); err != nil {
		t.Fatal(err)
	}
	if raw(`UPDATE objects SET state = 'approved', approval_id = (SELECT id FROM approvals WHERE object_id = objects.id AND action = 'approve') WHERE id = ?`, other) == nil {
		t.Fatal("used an approval that was overruled")
	}
	want := []string{"approve|cam|2026-12-10T12:00:00.000Z|we run it|", "revoke|cam|2026-12-10T13:00:00.000Z|sold|", "approve|SYSTEM|2026-12-10T14:00:00.000Z|under example.com|approve-subdomains"}
	if got := rows(t, store, `SELECT action, who, at, why, rule FROM approvals WHERE object_id = ? ORDER BY id`, host); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("history: %q", got)
	}
}
