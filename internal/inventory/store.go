// Package inventory keeps what Inspectyn knows about an attack surface in one
// SQLite file: objects, the links between them, and where every fact came
// from. It has no network access. Importing a report records what the report
// saw as candidates; it never contacts or approves anything.
package inventory

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// applicationID marks the file as an Inspectyn inventory ("INSP"), so that
// --db never adds tables to some other program's database.
const applicationID = 0x494e5350

const timeFormat = "2006-01-02T15:04:05.000Z"

//go:embed schema/*.sql
var schemaFiles embed.FS

type Type string

const (
	Apex          Type = "apex"
	Host          Type = "host"
	Address       Type = "address"
	Netblock      Type = "netblock"
	ASN           Type = "asn"
	Certificate   Type = "certificate"
	Technology    Type = "technology"
	Vulnerability Type = "vulnerability"
	Provider      Type = "provider"
	Origin        Type = "origin"
)

var idPrefixes = map[Type]string{
	Apex: "DOM", Host: "HST", Address: "IP", Netblock: "NET", ASN: "ASN",
	Certificate: "CRT", Technology: "TEC", Vulnerability: "VUL", Provider: "PRV", Origin: "ORI",
}

// Where a property value came from.
const (
	sourceDNS   = "dns"
	sourceSweep = "sweep"
	sourceIntel = "intel"
)

// Lifecycle states, and the decisions that lead to them.
const (
	Candidate = "candidate"
	Approved  = "approved"
	Ignored   = "ignored"

	Approve = "approve"
	Ignore  = "ignore"
	Revoke  = "revoke"
)

type Store struct{ db *sql.DB }

// DefaultPath is the database used when the user names no file.
func DefaultPath() (string, error) {
	home, _ := os.UserHomeDir()
	base := ""
	switch runtime.GOOS {
	case "windows":
		base = os.Getenv("LocalAppData")
	case "darwin":
		if home != "" {
			base = filepath.Join(home, "Library", "Application Support")
		}
	default:
		base = os.Getenv("XDG_DATA_HOME")
		if !filepath.IsAbs(base) { // the XDG specification says to ignore it
			base = ""
			if home != "" {
				base = filepath.Join(home, ".local", "share")
			}
		}
	}
	if base == "" {
		return "", errors.New("no user data directory was found; choose a file with --db")
	}
	return filepath.Join(base, "inspectyn", "inspectyn.db"), nil
}

// Open opens the inventory at path, creating it if it doesn't exist.
func Open(ctx context.Context, path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if path == "" || err != nil {
		return nil, errors.New("the inventory path is not valid")
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
		return nil, fmt.Errorf("the inventory directory could not be created: %w", err)
	}
	// Create the file here so that only its owner can read it: it is a map of
	// everything the user runs.
	file, err := os.OpenFile(absolute, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, fmt.Errorf("the inventory could not be opened: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("the inventory could not be opened: %w", err)
	}
	db, err := sql.Open("sqlite", dataSource(absolute))
	if err != nil {
		return nil, fmt.Errorf("the inventory could not be opened: %w", err)
	}
	db.SetMaxOpenConns(1)
	store := &Store{db: db}
	if err := store.migrate(ctx); err != nil {
		db.Close()
		return nil, explain(err)
	}
	return store, nil
}

func (s *Store) Close() error { return s.db.Close() }

// dataSource builds a file: URI, so a path containing "?", "#" or "%" cannot
// be read as options. Transactions take the write lock when they start.
func dataSource(absolute string) string {
	path := filepath.ToSlash(absolute)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path // C:/data becomes file:///C:/data
	}
	options := url.Values{"_busy_timeout": {"5000"}, "_foreign_keys": {"1"}, "_txlock": {"immediate"}, "_dqs": {"0"}}
	return (&url.URL{Scheme: "file", Path: path, RawQuery: options.Encode()}).String()
}

// migrate brings the schema up to date in one transaction.
func (s *Store) migrate(ctx context.Context) error {
	files, err := schemaFiles.ReadDir("schema")
	if err != nil {
		return err
	}
	// Most opens find nothing to do, and shouldn't wait for a run to finish.
	if version, err := schemaVersion(ctx, s.db, len(files)); err != nil || version == len(files) {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		version, err := schemaVersion(ctx, tx, len(files))
		if err != nil {
			return err
		}
		for i := version; i < len(files); i++ {
			script, err := schemaFiles.ReadFile("schema/" + files[i].Name())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, string(script)); err != nil {
				return fmt.Errorf("the inventory schema %s could not be applied: %w", files[i].Name(), err)
			}
		}
		_, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d; PRAGMA user_version = %d", applicationID, len(files)))
		return err
	})
}

// schemaVersion returns 0 for a new file, and refuses a database that isn't an
// inventory this version can read.
func schemaVersion(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, newest int) (int, error) {
	var application, version, tables int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT application_id FROM pragma_application_id), (SELECT user_version FROM pragma_user_version), (SELECT count(*) FROM sqlite_schema)`).Scan(&application, &version, &tables); err != nil {
		return 0, err
	}
	if application != applicationID && (application != 0 || version != 0 || tables != 0) {
		return 0, errors.New("the file is a database, but not an Inspectyn inventory")
	}
	if version > newest {
		return 0, errors.New("the inventory was made by a newer version of Inspectyn")
	}
	return version, nil
}

func (s *Store) transaction(ctx context.Context, work func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after a commit
	if err := work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// explain turns the SQLite failures a user can act on into plain words.
func explain(err error) error {
	var failure *sqlite.Error
	if errors.As(err, &failure) {
		switch failure.Code() & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return errors.New("the inventory is in use by another run; try again when it finishes")
		case sqlite3.SQLITE_NOTADB:
			return errors.New("the file is not an Inspectyn inventory")
		case sqlite3.SQLITE_CORRUPT:
			return errors.New("the inventory is damaged; restore it from a backup")
		}
	}
	return err
}

// Decision is one entry in the approval history. Rule names the rule that
// decided, and is empty when a person did.
type Decision struct {
	ObjectID, Action, Who, Why, Rule string
	At                               time.Time
}

// Decide records a decision and moves its object to the matching state. The
// database refuses a decision that doesn't say who, when and why, and refuses
// to approve an object any other way.
func (s *Store) Decide(ctx context.Context, decision Decision) error {
	states := map[string]string{Approve: Approved, Ignore: Ignored, Revoke: Candidate}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		// Left empty, a missing time fails the same check as a missing name.
		at, rule := "", sql.NullString{String: decision.Rule, Valid: decision.Rule != ""}
		if !decision.At.IsZero() {
			at = decision.At.UTC().Format(timeFormat)
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO approvals (object_id, action, who, at, why, rule) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
			decision.ObjectID, decision.Action, decision.Who, at, decision.Why, rule).Scan(&id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE objects SET state = ?1, approval_id = CASE WHEN ?1 = 'approved' THEN ?2 ELSE approval_id END WHERE id = ?3`,
			states[decision.Action], id, decision.ObjectID)
		return err
	})
	if err != nil {
		return fmt.Errorf("the decision on %q was refused: %w", decision.ObjectID, explain(err))
	}
	return nil
}
