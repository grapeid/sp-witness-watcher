package store

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

func link(ilk, said, prior string, sn int) map[string]interface{} {
	return map[string]interface{}{"t": ilk, "d": said, "p": prior, "i": "EAid", "s": fmt.Sprintf("%x", sn)}
}

func aReceipt(said string) (string, string) { return "BWitness", "sig-" + said }

// Whatever was judged, and whatever arrived since, the store replaces
// interactions only, only after the event the rotation follows, and stores no
// event that follows a replaced one.
func TestTheStoreChecksAgainWhatAReplacementRestsOn(t *testing.T) {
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
	replace := func(ev map[string]interface{}, sn int) error {
		_, err := st.Supersede("EAid", sn, ev, "cmF3", "sig", aReceipt)
		return err
	}
	for what, c := range map[string]struct {
		ev   map[string]interface{}
		sn   int
		want error
	}{
		"a rotation after an event not held there": {link("rot", "R2", "Eother", 2), 2, ErrFollowsReplaced},
		"a rotation past the end":                  {link("rot", "R3", "E2", 3), 3, ErrConflict},
		"an interaction":                           {link("ixn", "X1", "E0", 1), 1, nil},
		"a delegated rotation":                     {link("drt", "D1", "E0", 1), 1, nil},
		"an event at the inception's place":        {link("rot", "R0", "", 0), 0, nil},
	} {
		if err := replace(c.ev, c.sn); err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	if tip, said, _ := st.UnbrokenTip("EAid"); tip != 2 || said != "E2" {
		t.Fatalf("a refused replacement moved the tip to %d %s", tip, said)
	}
	if gone, _ := st.SupersededEvents("EAid"); len(gone) != 0 {
		t.Fatalf("a refused replacement left %d events as replaced", len(gone))
	}

	if err := replace(link("rot", "R1", "E0", 1), 1); err != nil {
		t.Fatal(err)
	}
	if err := replace(link("rot", "R1", "E0", 1), 1); err != nil {
		t.Fatalf("the rotation again: %v", err)
	}
	if gone, _ := st.SupersededEvents("EAid"); len(gone) != 2 {
		t.Fatalf("%d events kept as replaced, want 2", len(gone))
	}
	// Judged while E1 and E2 were held: each names a replaced event as its prior.
	if err := put(link("ixn", "E2b", "E1", 2), 2); !errors.Is(err, ErrFollowsReplaced) {
		t.Fatalf("an event after a replaced one, at the next place: %v", err)
	}
	if err := put(link("ixn", "E3", "E2", 3), 3); !errors.Is(err, ErrFollowsReplaced) {
		t.Fatalf("an event after a replaced one, further on: %v", err)
	}
	if err := put(link("ixn", "E2c", "R1", 2), 2); err != nil {
		t.Fatal(err)
	}
	if err := replace(link("rot", "R2b", "E1", 2), 2); !errors.Is(err, ErrFollowsReplaced) {
		t.Fatalf("a rotation after a replaced event: %v", err)
	}
	// Whatever the caller judged, a rotation is never replaced.
	if err := replace(link("rot", "R1b", "E0", 1), 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("a rotation was replaced: %v", err)
	}
	// Nor is anything in a log with an empty place.
	if err := put(link("ixn", "E5", "E4", 5), 5); err != nil {
		t.Fatal(err)
	}
	if err := replace(link("rot", "R2", "R1", 2), 2); !errors.Is(err, ErrConflict) {
		t.Fatalf("a log with an empty place was replaced: %v", err)
	}
	if log, err := st.UnbrokenLog("EAid"); err != nil || len(log) != 3 {
		t.Fatalf("%d events held (%v)", len(log), err)
	}
}

// A conflict can be found before a recovery and written down after it. An
// interaction of the replaced history is then no second history; one of the
// recovered log is, and so is a rotation.
func TestAConflictWrittenDownAfterARecoveryIsKeptOnlyWhenItIsOne(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	put := func(ev map[string]interface{}, sn int) {
		if _, _, err := st.AcceptEvent("EAid", sn, ev, "cmF3", "sig"); err != nil {
			t.Fatal(err)
		}
	}
	put(link("icp", "E0", "", 0), 0)
	put(link("ixn", "E1", "E0", 1), 1)
	put(link("ixn", "E2", "E1", 2), 2)
	if _, err := st.Supersede("EAid", 1, link("rot", "R1", "E0", 1), "cmF3", "sig", aReceipt); err != nil {
		t.Fatal(err)
	}
	put(link("ixn", "N2", "R1", 2), 2)
	for _, c := range []struct {
		what string
		ev   map[string]interface{}
		sn   int
		kept bool
	}{
		{"an interaction at the rotation's place", link("ixn", "X1", "E0", 1), 1, false},
		{"an interaction after a replaced one", link("ixn", "X2", "E1", 2), 2, false},
		{"another interaction of the recovered log", link("ixn", "X3", "R1", 2), 2, true},
		{"the rotation itself, held by now", link("rot", "R1", "E0", 1), 1, false},
		{"another rotation at the rotation's place", link("rot", "X4", "E0", 1), 1, true},
	} {
		before, _ := st.ConflictingEvents("EAid")
		raw, _ := json.Marshal(c.ev)
		if err := st.KeepConflicting("EAid", c.sn, c.ev["d"].(string), base64.StdEncoding.EncodeToString(raw), "sig"); err != nil {
			t.Fatal(err)
		}
		if after, _ := st.ConflictingEvents("EAid"); (len(after) > len(before)) != c.kept {
			t.Errorf("%s: kept %v, want %v", c.what, !c.kept, c.kept)
		}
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
	if _, err := st.Supersede("EAid", 1, link("rot", "R1", "E0", 1), "cmF3", "sig", aReceipt); err != nil {
		t.Fatal(err)
	}
	if seen, _ := st.Observation("EAid", 1); !seen.Held || seen.At != clock.Format(time.RFC3339) {
		t.Fatalf("the rotation's digest is dated %s", seen.At)
	}
	gone, _ := st.SupersededEvents("EAid")
	if len(gone) != 1 || gone[0].ObservedAt != then.Format(time.RFC3339) || gone[0].ReceivedAt != then.Format(time.RFC3339) {
		t.Fatalf("the replaced event's dates are not kept: %+v", gone)
	}
	if ok, err := st.Established("EAid"); err != nil || !ok {
		t.Fatalf("an identity with two days of history counts as new after its recovery (%v)", err)
	}
}
