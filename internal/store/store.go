package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ServiceStore holds witness KEL replicas, watcher observations, and enrollments.
type ServiceStore struct {
	db *sql.DB
}

func Open(dir string) (*ServiceStore, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	// The wait for a busy database is set on every connection the pool opens:
	// a PRAGMA run once applies to one connection only.
	db, err := sql.Open("sqlite", filepath.Join(dir, "witness-watcher.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	for _, p := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, err
		}
	}
	s := &ServiceStore{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *ServiceStore) Close() error { return s.db.Close() }

func (s *ServiceStore) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS enrollments (
    aid TEXT PRIMARY KEY,
    controller_aid TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    observed_since TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kel_events (
    aid TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    event_json TEXT NOT NULL,
    event_digest TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (aid, sequence_num)
);
CREATE TABLE IF NOT EXISTS observations (
    aid TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    kel_digest TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (aid, sequence_num)
);
-- The highest place each identity's log is held with nothing missing below
-- it, kept as events arrive, so the tip is answered without reading the log.
CREATE TABLE IF NOT EXISTS unbroken_tips (
    aid TEXT PRIMARY KEY,
    sequence_num INTEGER NOT NULL,
    said TEXT NOT NULL
);
-- Events held back because the event before them had not arrived: taken up,
-- in order, once it does. Bounded per identity, and expired.
CREATE TABLE IF NOT EXISTS escrowed_events (
    aid TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    said TEXT NOT NULL,
    raw_b64 TEXT NOT NULL,
    cesr_signature TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (aid, said)
);
-- Every row moved by a repair of sequence numbers, before and after, with a
-- copy of the row as it was.
CREATE TABLE IF NOT EXISTS sequence_repairs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    aid TEXT NOT NULL,
    kind TEXT NOT NULL,
    seq_before INTEGER NOT NULL,
    seq_after INTEGER NOT NULL,
    digest_before TEXT NOT NULL,
    digest_after TEXT NOT NULL,
    row_before TEXT NOT NULL,
    repaired_at TEXT NOT NULL
);
-- A correctly signed event at a place this service already held a different
-- event at: the second history, kept as it was published so it can be handed to
-- anybody who asks, with the first, as proof of two histories. Nothing held
-- here is rewritten for it; the first-seen event stays where it is.
CREATE TABLE IF NOT EXISTS conflicting_events (
    aid TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    said TEXT NOT NULL,
    raw_b64 TEXT NOT NULL,
    cesr_signature TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (aid, said)
);
-- Events a recovery rotation replaced, moved here in the transaction that
-- stored the rotation: each as its controller published and signed it, with the
-- receipt this witness had given it, the digest it had answered with and when it
-- was received. Never deleted: they are the evidence of what this witness
-- attested to before the recovery. id is the order they were moved in.
CREATE TABLE IF NOT EXISTS superseded_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    aid TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    said TEXT NOT NULL,
    event_json TEXT NOT NULL,
    raw_b64 TEXT NOT NULL,
    cesr_signature TEXT NOT NULL,
    event_digest TEXT NOT NULL,
    received_at TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    witness_aid TEXT NOT NULL,
    witness_receipt TEXT NOT NULL,
    superseded_by TEXT NOT NULL,
    superseded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS superseded_events_by_aid ON superseded_events (aid, sequence_num);
CREATE TABLE IF NOT EXISTS digest_conflicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    aid TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    digest_a TEXT NOT NULL,
    digest_b TEXT NOT NULL,
    detected_at TEXT NOT NULL
);
`)
	if err != nil {
		return err
	}
	// Each event as its controller published and signed it, so it can be
	// handed back exactly (GET /witness/kel/{aid}/event/{sn}); and who sent
	// each event held back, so one sender cannot fill the escrow; and the recovery
	// rotation that settled a conflict, which is then kept but no longer served.
	for _, col := range []struct{ table, name string }{
		{"kel_events", "raw_b64"}, {"kel_events", "cesr_signature"}, {"escrowed_events", "client_ip"},
		{"conflicting_events", "settled_by"},
	} {
		if err := s.addColumn(col.table, col.name); err != nil {
			return err
		}
	}
	return nil
}

// addColumn adds a text column to a table that lacks it.
func (s *ServiceStore) addColumn(table, name string) error {
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var have string
		if err := rows.Scan(&have); err != nil {
			return err
		}
		if have == name {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	_, err = s.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + name + ` TEXT NOT NULL DEFAULT ''`)
	return err
}

// EventAt is the event held at sn of aid's log as its controller published
// and signed it; ok is false when none is held there, or it was held before
// witnesses kept the bytes.
func (s *ServiceStore) EventAt(aid string, sn int) (rawB64, sig string, ok bool, err error) {
	err = s.db.QueryRow(`SELECT raw_b64, cesr_signature FROM kel_events WHERE aid=? AND sequence_num=?`, aid, sn).Scan(&rawB64, &sig)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return rawB64, sig, rawB64 != "" && sig != "", nil
}

// ErrUnread is a log the database did not give: it says nothing about the log,
// or about an event judged against it, which is then not judged.
var ErrUnread = errors.New("this witness could not read what it holds; send it again")

// PublishedEvent is one held event as its controller published and signed it:
// the bytes, and every controller signature over them.
type PublishedEvent struct {
	Raw  []byte
	Sigs []string
}

// PublishedLogBefore is aid's log from its inception up to, but not including,
// sn, as its controller published and signed each event, in order.
//
// It is all or nothing. A place below sn that is not held, or an event held
// before witnesses kept the bytes and signatures, makes it an error rather than
// a shorter log: what the caller checks against it (the key state in force) is
// only sound against the whole history, and a log with a hole in it would
// answer a narrower question than the one asked.
func (s *ServiceStore) PublishedLogBefore(aid string, sn int) ([]PublishedEvent, error) {
	out, err := s.publishedLog(aid, sn)
	if err == nil && len(out) != sn {
		return nil, fmt.Errorf("this witness does not hold place %d of the log", len(out))
	}
	return out, err
}

// WholePublishedLog is everything held of aid's log, as PublishedLogBefore gives
// it. An empty place with events after it makes it an error.
func (s *ServiceStore) WholePublishedLog(aid string) ([]PublishedEvent, error) {
	return s.publishedLog(aid, math.MaxInt64)
}

func (s *ServiceStore) publishedLog(aid string, before int) ([]PublishedEvent, error) {
	rows, err := s.db.Query(`SELECT sequence_num, raw_b64, cesr_signature FROM kel_events WHERE aid=? AND sequence_num>=0 AND sequence_num<? ORDER BY sequence_num`, aid, before)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrUnread, err)
	}
	defer rows.Close()
	var out []PublishedEvent
	for rows.Next() {
		var at int
		var rawB64, sig string
		if err := rows.Scan(&at, &rawB64, &sig); err != nil {
			return nil, fmt.Errorf("%w (%v)", ErrUnread, err)
		}
		if at != len(out) {
			return nil, fmt.Errorf("this witness does not hold place %d of the log", len(out))
		}
		if rawB64 == "" || sig == "" {
			return nil, fmt.Errorf("this witness holds place %d of the log without the bytes and "+
				"signature it was published with", at)
		}
		raw, err := base64.StdEncoding.DecodeString(rawB64)
		if err != nil {
			return nil, fmt.Errorf("place %d of the log is held unreadably: %w", at, err)
		}
		out = append(out, PublishedEvent{Raw: raw, Sigs: DecodeSignatures(sig)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrUnread, err)
	}
	return out, nil
}

// EncodeSignatures is the controller signatures over one event as the one text
// column they are kept in: the signature itself when there is one, which is
// what every event held before several were kept looks like, and a JSON list
// when there are more.
func EncodeSignatures(sigs []string) string {
	switch len(sigs) {
	case 0:
		return ""
	case 1:
		return sigs[0]
	}
	b, _ := json.Marshal(sigs)
	return string(b)
}

// DecodeSignatures is EncodeSignatures read back.
func DecodeSignatures(stored string) []string {
	if strings.HasPrefix(stored, "[") {
		var sigs []string
		if json.Unmarshal([]byte(stored), &sigs) == nil {
			return sigs
		}
	}
	if stored == "" {
		return nil
	}
	return []string{stored}
}

func (s *ServiceStore) Enroll(aid, controllerAID string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	// observed_since is first-wins and is never moved forward.
	//
	// It used to be overwritten on conflict, so a second enrolment for an AID
	// already enrolled reset it to the present. That field is handed back as
	// part of this service's answer — it is the watcher's testimony about how
	// long it has been looking, which is most of what the opinion is worth —
	// and /enroll takes any AID from anyone. So a stranger could take a witness
	// that had observed an identity for a year and reset it to five seconds
	// ago, discarding exactly the window in which a fork would have shown.
	//
	// Re-enrolling still reactivates a withdrawn enrolment, because that is a
	// real thing a controller may want. It just cannot rewrite history.
	_, err := s.db.Exec(`
		INSERT INTO enrollments (aid, controller_aid, enrolled_at, status, observed_since)
		VALUES (?, ?, ?, 'active', ?)
		ON CONFLICT(aid) DO UPDATE SET status='active'`,
		aid, controllerAID, now, now)
	return err
}

func (s *ServiceStore) IsEnrolled(aid string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM enrollments WHERE aid=? AND status='active'`, aid).Scan(&n)
	return n > 0, err
}

func (s *ServiceStore) ObservedSince(aid string) (string, error) {
	var ts string
	err := s.db.QueryRow(`SELECT observed_since FROM enrollments WHERE aid=?`, aid).Scan(&ts)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return ts, err
}

// StoreEvent stores a witness KEL event; returns conflict if same seq different digest.
func (s *ServiceStore) GetKELEvents(aid string) ([]map[string]interface{}, error) {
	rows, err := s.db.Query(`SELECT event_json FROM kel_events WHERE aid=? ORDER BY sequence_num`, aid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]interface{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var ev map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// maxConflictingPerIdentity bounds what one identity can make this service keep
// of each kind: interactions, and events that set its keys. Only an event its
// controller signed reaches here, so the bound is for a controller that signs
// without end. Each kind has its own, so interactions, which a later recovery
// settles, cannot use up the room for a second rotation, which nothing settles.
const maxConflictingPerIdentity = 32

// ConflictingEvent is an event kept beside the one this service holds at its place.
type ConflictingEvent struct {
	SequenceNum   int
	SAID          string
	RawB64        string
	CesrSignature string
}

// KeepConflicting keeps a correctly signed event that conflicts with the one
// held at its place, exactly as published. Keeping it again is a no-op.
//
// The log can change after the conflict was found and before this is called. An
// event held at its place by now conflicts with nothing. An interaction of a
// history a recovery rotation has replaced is no second history, and Supersede
// did not see it to settle. Neither is kept.
func (s *ServiceStore) KeepConflicting(aid string, sn int, said, rawB64, sig string) error {
	return s.immediately(func(ctx context.Context, c *sql.Conn) error {
		var held int
		if err := c.QueryRowContext(ctx, `SELECT COUNT(1) FROM kel_events WHERE aid=? AND sequence_num=? AND json_extract(event_json, '$.d')=?`,
			aid, sn, said).Scan(&held); err != nil || held > 0 {
			return err
		}
		if isInteraction(rawB64) {
			var replaced int
			if err := c.QueryRowContext(ctx, `SELECT COUNT(1) FROM superseded_events WHERE aid=? AND (said=? OR
					(sequence_num=? AND superseded_by=(SELECT json_extract(event_json, '$.d') FROM kel_events WHERE aid=? AND sequence_num=?)))`,
				aid, publishedEvent(rawB64).Prior, sn, aid, sn).Scan(&replaced); err != nil || replaced > 0 {
				return err
			}
		}
		kept, err := conflictingIn(ctx, c, aid)
		if err != nil {
			return err
		}
		n := 0
		for _, k := range kept {
			if k.SAID == said {
				return nil
			}
			if isInteraction(k.RawB64) == isInteraction(rawB64) {
				n++
			}
		}
		if n >= maxConflictingPerIdentity {
			log.Printf("[witness] %s has %d conflicts of one kind kept; %s at %d is not kept", aid, n, said, sn)
			return nil
		}
		_, err = c.ExecContext(ctx, `INSERT OR IGNORE INTO conflicting_events (aid, sequence_num, said, raw_b64, cesr_signature, received_at) VALUES (?,?,?,?,?,?)`,
			aid, sn, said, rawB64, sig, Now().UTC().Format(time.RFC3339))
		return err
	})
}

// ConflictingEvents are the events kept beside the ones held, in the order seen,
// but for those a recovery rotation has settled (Supersede).
func (s *ServiceStore) ConflictingEvents(aid string) ([]ConflictingEvent, error) {
	return conflictingIn(context.Background(), s.db, aid)
}

// querier is the database, a connection to it or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func conflictingIn(ctx context.Context, q querier, aid string) ([]ConflictingEvent, error) {
	rows, err := q.QueryContext(ctx, `SELECT sequence_num, said, raw_b64, cesr_signature FROM conflicting_events WHERE aid=? AND settled_by='' ORDER BY sequence_num, received_at`, aid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConflictingEvent
	for rows.Next() {
		var c ConflictingEvent
		if err := rows.Scan(&c.SequenceNum, &c.SAID, &c.RawB64, &c.CesrSignature); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ServedEvent is one held event as this service serves it: the parsed form, and
// the bytes and signatures it was published with ("" when it was held before
// those were kept).
type ServedEvent struct {
	Event         map[string]interface{}
	RawB64        string
	CesrSignature string
}

// ServedLog is aid's held log, by place, and the conflicts served beside it,
// both as they stood at one moment, even while a recovery rotation is replacing
// events and settling conflicts.
func (s *ServiceStore) ServedLog(aid string) ([]ServedEvent, []ConflictingEvent, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT event_json, raw_b64, cesr_signature FROM kel_events WHERE aid=? ORDER BY sequence_num`, aid)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []ServedEvent
	for rows.Next() {
		var e ServedEvent
		var parsed string
		if err := rows.Scan(&parsed, &e.RawB64, &e.CesrSignature); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal([]byte(parsed), &e.Event); err != nil {
			return nil, nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows.Close()
	conflicts, err := conflictingIn(context.Background(), tx, aid)
	return out, conflicts, err
}

// Holds is whether anything a read is answered from is held under aid.
func (s *ServiceStore) Holds(aid string) (bool, error) {
	var held bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM kel_events WHERE aid=?)
		OR EXISTS(SELECT 1 FROM observations WHERE aid=?)
		OR EXISTS(SELECT 1 FROM conflicting_events WHERE aid=?)`, aid, aid, aid).Scan(&held)
	return held, err
}

// Observed is what this service answers about one place of a log.
type Observed struct {
	// Held is whether it holds the log through there; Digest is then the rolling
	// digest, and At when it first saw the log through there.
	Held       bool
	Digest, At string
	// RivalAtOrBelow is whether a conflicting event is served at or below it.
	RivalAtOrBelow bool
}

// Observation is what this service holds at place seq. It is one query, so what
// is signed from it was all true at one moment.
func (s *ServiceStore) Observation(aid string, seq int) (Observed, error) {
	var digest, at sql.NullString
	var o Observed
	err := s.db.QueryRow(`SELECT o.kel_digest, o.observed_at,
			EXISTS(SELECT 1 FROM conflicting_events WHERE aid=? AND sequence_num<=? AND settled_by='')
		FROM (SELECT 1) LEFT JOIN observations o ON o.aid=? AND o.sequence_num=?`, aid, seq, aid, seq).Scan(&digest, &at, &o.RivalAtOrBelow)
	o.Held, o.Digest, o.At = digest.Valid, digest.String, at.String
	return o, err
}
