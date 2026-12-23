package store

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func link(ilk, said, prior string, sn int) map[string]interface{} {
	return map[string]interface{}{"t": ilk, "d": said, "p": prior, "i": "EAid", "s": fmt.Sprintf("%x", sn)}
}

func aReceipt(said string) (string, string) { return "BWitness", "sig-" + said }

// The store takes a replacement only for the log it was judged against, and an
// event judged against a log since replaced is not stored on the new one. The
// callers hold a lock for each identity; this is what holds without it.
func TestAnEventJudgedAgainstALogThatMovedIsNotStored(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	put := func(ev map[string]interface{}, sn int) error {
		_, _, err := st.AcceptEvent("EAid", sn, ev, "cmF3", "sig")
		return err
	}
	for sn, ev := range []map[string]interface{}{link("icp", "E0", "", 0), link("ixn", "E1", "E0", 1), link("ixn", "E2", "E1", 2)} {
		if err := put(ev, sn); err != nil {
			t.Fatal(err)
		}
	}
	replace := func(ev map[string]interface{}, sn, tip int, tipSAID string) error {
		_, err := st.Supersede("EAid", sn, ev, "cmF3", "sig", tip, tipSAID, aReceipt)
		return err
	}
	rot := link("rot", "R1", "E0", 1)
	for what, err := range map[string]error{
		"a shorter log":            replace(rot, 1, 1, "E1"),
		"a longer log":             replace(rot, 1, 3, "E3"),
		"another event at the end": replace(rot, 1, 2, "Eother"),
	} {
		if !errors.Is(err, ErrLogMoved) {
			t.Fatalf("a replacement judged against %s: %v", what, err)
		}
	}
	if err := replace(link("ixn", "X1", "E0", 1), 1, 2, "E2"); err == nil {
		t.Fatal("an interaction replaced events")
	}
	if tip, said, _ := st.UnbrokenTip("EAid"); tip != 2 || said != "E2" {
		t.Fatalf("a refused replacement moved the tip to %d %s", tip, said)
	}
	if gone, _ := st.SupersededEvents("EAid"); len(gone) != 0 {
		t.Fatalf("a refused replacement left %d events as replaced", len(gone))
	}

	if err := replace(rot, 1, 2, "E2"); err != nil {
		t.Fatal(err)
	}
	// Judged while E1 and E2 were held: each names a replaced event as its prior.
	if err := put(link("ixn", "E2b", "E1", 2), 2); !errors.Is(err, ErrLogMoved) {
		t.Fatalf("an event after a replaced one, at the next place: %v", err)
	}
	if err := put(link("ixn", "E3", "E2", 3), 3); !errors.Is(err, ErrLogMoved) {
		t.Fatalf("an event after a replaced one, further on: %v", err)
	}
	// Whatever the caller judged, a rotation is never replaced.
	if err := put(link("ixn", "E2c", "R1", 2), 2); err != nil {
		t.Fatal(err)
	}
	if err := replace(link("rot", "R1b", "E0", 1), 1, 2, "E2c"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a rotation was replaced: %v", err)
	}
	log, err := st.UnbrokenLog("EAid")
	if err != nil || len(log) != 3 {
		t.Fatalf("%d events held (%v)", len(log), err)
	}
}

// The digest at the replaced place is first seen when the rotation is, and the
// dates of what it replaced are kept with it. An identity recovering from a theft
// is no less established for it.
func TestAReplacementIsDatedWhenItIsSeenAndKeepsTheHistoryItReplaced(t *testing.T) {
	then := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := then
	Now = func() time.Time { return clock }
	defer func() { Now = time.Now }()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for sn, ev := range []map[string]interface{}{link("icp", "E0", "", 0), link("ixn", "E1", "E0", 1)} {
		if _, _, err := st.AcceptEvent("EAid", sn, ev, "cmF3", "sig"); err != nil {
			t.Fatal(err)
		}
	}
	clock = then.Add(48 * time.Hour)
	if _, err := st.Supersede("EAid", 1, link("rot", "R1", "E0", 1), "cmF3", "sig", 1, "E1", aReceipt); err != nil {
		t.Fatal(err)
	}
	if _, at, ok, _ := st.Observation("EAid", 1); !ok || at != clock.Format(time.RFC3339) {
		t.Fatalf("the rotation's digest is dated %s", at)
	}
	gone, _ := st.SupersededEvents("EAid")
	if len(gone) != 1 || gone[0].ObservedAt != then.Format(time.RFC3339) || gone[0].ReceivedAt != then.Format(time.RFC3339) {
		t.Fatalf("the replaced event's dates are not kept: %+v", gone)
	}
	if ok, err := st.Established("EAid"); err != nil || !ok {
		t.Fatalf("an identity with two days of history counts as new after its recovery (%v)", err)
	}
}
