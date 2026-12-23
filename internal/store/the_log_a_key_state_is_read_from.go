package store

import "fmt"

// HeldEvent is one event of a log as this witness holds it: where it stands,
// the bytes its controller published (base64, empty for an event held before
// witnesses kept them), the parsed form kept beside them, and when it was
// stored (RFC 3339).
type HeldEvent struct {
	SequenceNum int
	RawB64      string
	EventJSON   string
	ReceivedAt  string
}

// UnbrokenLog is aid's log from its inception to its unbroken tip, in order:
// the events a key state is stated from. Nothing past a place left empty is
// included, for the same reason the tip stops there. It is empty when no
// inception is held.
//
// The tip and the events below it are read in one query, so the log is one this
// witness held at one moment, also while a recovery rotation replaces its end.
func (s *ServiceStore) UnbrokenLog(aid string) ([]HeldEvent, error) {
	// Asked first because it works out and keeps the tip of a log held from
	// before tips were kept.
	tip, _, err := s.UnbrokenTip(aid)
	if err != nil || tip < 0 {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT sequence_num, raw_b64, event_json, received_at FROM kel_events
		WHERE aid=? AND sequence_num>=0 
		AND sequence_num<=(SELECT sequence_num FROM unbroken_tips WHERE aid=?) ORDER BY sequence_num`, aid, aid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]HeldEvent, 0, tip+1)
	for rows.Next() {
		var e HeldEvent
		if err := rows.Scan(&e.SequenceNum, &e.RawB64, &e.EventJSON, &e.ReceivedAt); err != nil {
			return nil, err
		}
		if e.SequenceNum != len(out) {
			return nil, fmt.Errorf("this witness does not hold place %d of the log below its tip", len(out))
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
