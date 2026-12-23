package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/grapeid/sp-witness-watcher/internal/digest"
)

// Receipt is this witness's receipt of an event: who it is, and its signature
// over the event's identifier.
type Receipt func(said string) (witnessAID, signature string)

// SupersededEvent is an event a recovery rotation replaced, as this witness
// held it, with the receipt it had given it.
type SupersededEvent struct {
	SequenceNum    int
	SAID           string
	RawB64         string
	CesrSignature  string
	EventDigest    string
	ReceivedAt     string
	ObservedAt     string
	WitnessAID     string
	WitnessReceipt string
	SupersededBy   string
	SupersededAt   string
}

// Supersede stores a recovery rotation at its place and moves every event held
// from there to the end of the log to superseded_events, in one transaction.
//
// Whether the rotation may replace them is keri-go's judgement (Admit), made
// before this is called against the log ending at place tip with event tipSAID.
// That event's identifier commits to the whole log below it, so when it is still
// the end of what is held, what is replaced is what was judged; otherwise
// nothing is written and the answer is ErrLogMoved. As a second lock on the rule
// that matters most, anything but interactions in the way is refused here too.
//
// The rolling digest at the rotation's place is a new one, first seen now; the
// places after it are no longer held, so nothing is answered for them.
//
// A conflict at or after the rotation's place is settled by it when it is the
// rotation itself (refused before, held now) or an interaction (of the replaced
// end of the log). It is kept, and no longer served as a second history. A
// conflicting rotation is not settled: it is one.
func (s *ServiceStore) Supersede(aid string, seq int, event map[string]interface{}, rawB64, sig string,
	tip int, tipSAID string, receipt Receipt) (kelDigest string, err error) {

	said, _ := event["d"].(string)
	if t, _ := event["t"].(string); t != "rot" || said == "" || seq < 1 {
		return "", fmt.Errorf("only a rotation may replace events held")
	}
	err = s.immediately(func(ctx context.Context, c *sql.Conn) error {
		held, err := eventsIn(ctx, c, aid)
		if err != nil {
			return err
		}
		if len(held) == 0 || digest.CurrentSeq(held) != tip || len(held) != tip+1 || seq > tip {
			return ErrLogMoved
		}
		if last, _ := held[tip]["d"].(string); last != tipSAID {
			return ErrLogMoved
		}
		now := Now().UTC().Format(time.RFC3339)
		for _, ev := range held[seq:] {
			if t, _ := ev["t"].(string); t != "ixn" {
				return fmt.Errorf("%w at seq %d: a rotation may replace interactions only", ErrConflict, seq)
			}
			old, _ := ev["d"].(string)
			witness, given := receipt(old)
			res, err := c.ExecContext(ctx, `INSERT INTO superseded_events (aid, sequence_num, said, event_json, raw_b64,
					cesr_signature, event_digest, received_at, observed_at, witness_aid, witness_receipt, superseded_by, superseded_at)
				SELECT k.aid, k.sequence_num, ?, k.event_json, k.raw_b64, k.cesr_signature, k.event_digest, k.received_at,
					COALESCE((SELECT o.observed_at FROM observations o WHERE o.aid=k.aid AND o.sequence_num=k.sequence_num), ''),
					?, ?, ?, ?
				FROM kel_events k WHERE k.aid=? AND k.sequence_num=?`,
				old, witness, given, said, now, aid, digest.EventSeq(ev))
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("the event at place %d could not be kept as replaced (%d rows, %v)", digest.EventSeq(ev), n, err)
			}
		}
		for _, table := range []string{"kel_events", "observations"} {
			if _, err := c.ExecContext(ctx, `DELETE FROM `+table+` WHERE aid=? AND sequence_num>=?`, aid, seq); err != nil {
				return err
			}
		}
		all := append(held[:seq:seq], event)
		if kelDigest, err = digest.KelDigestAtSeq(all, seq); err != nil {
			return err
		}
		b, _ := json.Marshal(event)
		if _, err := c.ExecContext(ctx, `INSERT INTO kel_events (aid, sequence_num, event_json, event_digest, received_at, raw_b64, cesr_signature) VALUES (?,?,?,?,?,?,?)`,
			aid, seq, string(b), kelDigest, now, rawB64, sig); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO observations (aid, sequence_num, kel_digest, observed_at) VALUES (?,?,?,?)`,
			aid, seq, kelDigest, now); err != nil {
			return err
		}
		if err := settleConflicts(ctx, c, aid, seq, said); err != nil {
			return err
		}
		return advanceUnbrokenTip(ctx, c, aid, all)
	})
	return kelDigest, err
}

// HoldsPast says whether any event is held after place tip: with tip the
// unbroken tip, whether there is an empty place with events after it.
func (s *ServiceStore) HoldsPast(aid string, tip int) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM kel_events WHERE aid=? AND sequence_num>?`, aid, tip).Scan(&n)
	return n > 0, err
}

// settleConflicts marks the conflicts at or after seq that the rotation by
// settles (see Supersede).
func settleConflicts(ctx context.Context, c *sql.Conn, aid string, seq int, by string) error {
	rows, err := c.QueryContext(ctx, `SELECT said, raw_b64 FROM conflicting_events WHERE aid=? AND sequence_num>=? AND settled_by=''`, aid, seq)
	if err != nil {
		return err
	}
	defer rows.Close()
	var settled []string
	for rows.Next() {
		var said, rawB64 string
		if err := rows.Scan(&said, &rawB64); err != nil {
			return err
		}
		var ev struct {
			T string `json:"t"`
		}
		raw, err := base64.StdEncoding.DecodeString(rawB64)
		if err == nil {
			err = json.Unmarshal(raw, &ev)
		}
		if said == by || (err == nil && ev.T == "ixn") {
			settled = append(settled, said)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, said := range settled {
		if _, err := c.ExecContext(ctx, `UPDATE conflicting_events SET settled_by=? WHERE aid=? AND said=?`, by, aid, said); err != nil {
			return err
		}
	}
	return nil
}

// SupersededEvents are aid's replaced events, in the order they were replaced.
func (s *ServiceStore) SupersededEvents(aid string) ([]SupersededEvent, error) {
	rows, err := s.db.Query(`SELECT sequence_num, said, raw_b64, cesr_signature, event_digest, received_at, observed_at,
		witness_aid, witness_receipt, superseded_by, superseded_at FROM superseded_events WHERE aid=? ORDER BY id`, aid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SupersededEvent
	for rows.Next() {
		var e SupersededEvent
		if err := rows.Scan(&e.SequenceNum, &e.SAID, &e.RawB64, &e.CesrSignature, &e.EventDigest, &e.ReceivedAt,
			&e.ObservedAt, &e.WitnessAID, &e.WitnessReceipt, &e.SupersededBy, &e.SupersededAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
