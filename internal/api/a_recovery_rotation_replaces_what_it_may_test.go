package api

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	keri "github.com/grapeid/keri-go"
	"github.com/grapeid/sp-common/sign"

	"github.com/grapeid/sp-witness-watcher/internal/store"
)

// aKeptWitness is a witness whose store and identity are on disk, so it can be
// stopped and started again.
type aKeptWitness struct {
	t      *testing.T
	dir    string
	srv    *Server
	router http.Handler
}

func startWitness(t *testing.T, dir string) *aKeptWitness {
	t.Helper()
	w := &aKeptWitness{t: t, dir: dir}
	w.start()
	t.Cleanup(func() { w.srv.Store.Close() })
	return w
}

func (w *aKeptWitness) start() {
	w.t.Helper()
	st, err := store.Open(filepath.Join(w.dir, "db"))
	if err != nil {
		w.t.Fatal(err)
	}
	id, err := sign.LoadOrCreateIdentity(filepath.Join(w.dir, "id", "service_identity.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	w.srv = New(st, id)
	w.router = w.srv.Router()
}

func (w *aKeptWitness) restart() {
	w.t.Helper()
	if err := w.srv.Store.Close(); err != nil {
		w.t.Fatal(err)
	}
	w.start()
}

// tipIs asks for the signed tip and requires it to be sn and said.
func (w *aKeptWitness) tipIs(aid string, sn int, said, when string) {
	w.t.Helper()
	var tip struct {
		SN   int    `json:"sn"`
		SAID string `json:"said"`
	}
	getJSON(w.t, w.router, "/witness/kel/"+aid+"/tip?nonce=n", &tip)
	if tip.SN != sn || tip.SAID != said {
		w.t.Fatalf("%s: the tip is %d %s, want %d %s", when, tip.SN, tip.SAID, sn, said)
	}
}

// madeEvent is an event and its identifier.
type madeEvent struct {
	raw  []byte
	said string
}

func made(raw []byte, said string) madeEvent { return madeEvent{raw, said} }

// saying is an interaction that carries what, so two at one place differ.
func saying(t *testing.T, aid, prior string, sn int, what string) madeEvent {
	t.Helper()
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: aid, PriorSAID: prior, SN: sn,
		Data: []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"d":%q}`, what))}})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	return madeEvent{raw, ev.SAID}
}

// anIdentity is an inception by key a that commits to key b.
func anIdentity(t *testing.T) (aid string, icp madeEvent, a, b keyPair) {
	t.Helper()
	a, b = newKeyPair(t), newKeyPair(t)
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: pubs(a), NextDigests: digs(b), Derivation: "self-addressing"})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	return ev.Identifier, madeEvent{raw, ev.SAID}, a, b
}

// receiptIn requires an answer to be this witness's receipt of the event.
func (w *aKeptWitness) receiptIn(rec *httptest.ResponseRecorder, e madeEvent, what string) {
	w.t.Helper()
	wantStatus(w.t, rec, 200, what)
	var out struct {
		Witness string `json:"witness_aid"`
		Sig     string `json:"cesr_signature"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		w.t.Fatal(err)
	}
	if err := witnessproto.VerifyEventReceipt(out.Witness, e.raw, e.said, out.Sig, nil); err != nil || out.Witness != w.srv.Identity.AID {
		w.t.Fatalf("%s: not this witness's receipt: %v", what, err)
	}
}

// placeIsTaken requires the answer an Identity Agent reads as "this witness holds
// another event there" (the core's witnessRefusal): it looks for that word only.
func placeIsTaken(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	wantStatus(t, rec, 409, what)
	var out struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Error != "duplicate_sequence" {
		t.Fatalf("%s: not answered as a place taken: %s", what, rec.Body)
	}
}

// Whoever has an identity's current key can sign interactions; its owner takes
// it back with a rotation, by the keys committed to, straight after the newest
// establishment event. The witness takes and receipts that rotation, though it
// holds interactions there and after, and everything it answers follows it. What
// was replaced stays kept, with the receipts given for it, across restarts.
//
// Fails when the rotation is answered as a conflict, as it was.
func TestARecoveryRotationReplacesTheInteractionsHeldFromItsPlace(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	next := newKeyPair(t)
	one := saying(t, aid, icp.said, 1, "one")
	two := saying(t, aid, one.said, 2, "two")
	three := saying(t, aid, two.said, 3, "three")
	digests := map[string]string{}
	for i, e := range []madeEvent{icp, one, two, three} {
		w.receiptIn(postEvent(t, w.router, aid, e.raw, a.priv), e, fmt.Sprintf("event %d", i))
		seen, _ := w.srv.Store.Observation(aid, i)
		digests[e.said] = seen.Digest
	}
	w.restart()

	rot := made(rotate(t, aid, one.said, 2, []keyPair{b}, next))
	w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the recovery rotation")

	check := func(when string) {
		t.Helper()
		w.tipIs(aid, 2, rot.said, when)
		ks := stated(t, askKeyState(t, w.router, "/witness/ksn/"+aid, icp.raw), w.srv.Identity.AID, aid)
		if ks.SN != 2 || ks.SAID != rot.said {
			t.Fatalf("%s: the key state is stated as %d %s", when, ks.SN, ks.SAID)
		}
		log := getLog(t, w.router, aid)
		if len(log.KEL) != 3 || len(log.Conflicting) != 0 {
			t.Fatalf("%s: %d events and %d conflicts served", when, len(log.KEL), len(log.Conflicting))
		}
		var msgs [][]byte
		for i, want := range []madeEvent{icp, one, rot} {
			if !bytes.Equal(decodeB64(t, log.KEL[i]["raw_bytes_b64"]), want.raw) {
				t.Fatalf("%s: event %d is not served as published", when, i)
			}
			checkReceipt(t, w.srv, log.KEL[i]["witness_receipts"], want.raw, want.said, when)
			signed, err := signedMessage(want.raw, []string{log.KEL[i]["cesr_signature"].(string)})
			if err != nil {
				t.Fatal(err)
			}
			msgs = append(msgs, signed)
		}
		if _, err := keri.ValidateSignedKEL(msgs); err != nil {
			t.Fatalf("%s: the served log does not verify: %v", when, err)
		}

		// The watcher's answers: the replaced end is not testified to any more.
		for seq, held := range map[int]bool{1: true, 2: true, 3: false} {
			seen, err := w.srv.Store.Observation(aid, seq)
			d, ok := seen.Digest, seen.Held
			if err != nil || ok != held {
				t.Fatalf("%s: a digest at %d is held: %v, want %v (%v)", when, seq, ok, held, err)
			}
			if (seq == 1) != (d == digests[one.said]) || d == digests[two.said] {
				t.Fatalf("%s: the digest at %d is %s", when, seq, d)
			}
			if rivalFlagAt(t, w.router, aid, fmt.Sprint(seq)) {
				t.Fatalf("%s: a rival is reported at %d", when, seq)
			}
		}

		// The evidence.
		gone, err := w.srv.Store.SupersededEvents(aid)
		if err != nil || len(gone) != 2 {
			t.Fatalf("%s: %d replaced events kept (%v)", when, len(gone), err)
		}
		for i, want := range []madeEvent{two, three} {
			g := gone[i]
			raw, _ := base64.StdEncoding.DecodeString(g.RawB64)
			if !bytes.Equal(raw, want.raw) || g.SAID != want.said || g.SequenceNum != 2+i ||
				g.SupersededBy != rot.said || g.CesrSignature == "" || g.EventDigest != digests[want.said] ||
				g.ReceivedAt == "" || g.ObservedAt == "" || g.SupersededAt == "" {
				t.Fatalf("%s: the replaced event is not kept as it was held: %+v", when, g)
			}
			if err := witnessproto.VerifyEventReceipt(g.WitnessAID, want.raw, want.said, g.WitnessReceipt, nil); err != nil {
				t.Fatalf("%s: the receipt given for the replaced event does not verify: %v", when, err)
			}
		}
	}
	check("after the rotation")
	w.restart()
	check("after a restart")

	// Sent again, each is answered as before and nothing moves.
	w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the rotation sent again")
	placeIsTaken(t, postEvent(t, w.router, aid, two.raw, a.priv), "the first replaced event sent again")
	wantStatus(t, postEvent(t, w.router, aid, three.raw, a.priv), 400, "the second replaced event, past the end of the log")
	check("after everything was sent again")

	// The log goes on from the rotation, by its key only.
	four := saying(t, aid, rot.said, 3, "four")
	wantStatus(t, postEvent(t, w.router, aid, four.raw, a.priv), 400, "an interaction by the retired key")
	w.receiptIn(postEvent(t, w.router, aid, four.raw, b.priv), four, "the interaction after the rotation")
	w.tipIs(aid, 3, four.said, "after the log went on")

	// And again, from the next establishment event.
	rot3 := made(rotate(t, aid, rot.said, 3, []keyPair{next}, newKeyPair(t)))
	w.receiptIn(postEvent(t, w.router, aid, rot3.raw, next.priv), rot3, "a second recovery")
	w.tipIs(aid, 3, rot3.said, "after the second recovery")
	if gone, _ := w.srv.Store.SupersededEvents(aid); len(gone) != 3 {
		t.Fatalf("%d replaced events kept after the second recovery", len(gone))
	}
}

// Only an interaction can be replaced, only by a rotation, and only one after the
// newest establishment event. In every case below the witness receipts nothing,
// and its log, its digests and its record of replaced events do not change.
func TestNothingElseReplacesWhatIsHeld(t *testing.T) {
	aid, icp, a, b := anIdentity(t)
	c := newKeyPair(t)
	one := saying(t, aid, icp.said, 1, "one")
	two := saying(t, aid, one.said, 2, "two")
	rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, c)) // instead of one
	after := saying(t, aid, rot.said, 2, "after")
	late := made(rotate(t, aid, two.said, 3, []keyPair{b}, c))
	afterLate := saying(t, aid, late.said, 4, "after")
	stranger := newKeyPair(t)

	type sent struct {
		madeEvent
		by keyPair
	}
	history := map[string][]sent{
		"rotated at 1":              {{icp, a}, {rot, b}},
		"rotated at 1 and went on":  {{icp, a}, {rot, b}, {after, b}},
		"interactions only":         {{icp, a}, {one, a}, {two, a}},
		"rotated at 3 and went on":  {{icp, a}, {one, a}, {two, a}, {late, b}, {afterLate, b}},
		"rotated at 3, and no more": {{icp, a}, {one, a}, {two, a}, {late, b}},
	}
	for _, x := range []struct {
		name, holds string
		event       madeEvent
		by          keyPair
		code        int
	}{
		{"another rotation at the rotation's place", "rotated at 1", made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t))), b, 409},
		{"another rotation there, with an interaction after it", "rotated at 1 and went on", made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t))), b, 409},
		{"a rotation below a later rotation", "rotated at 3 and went on", rot, b, 409},
		{"a rotation below a later rotation that is the newest event", "rotated at 3, and no more", made(rotate(t, aid, one.said, 2, []keyPair{b}, c)), b, 409},
		{"another rotation at the later rotation's place", "rotated at 3 and went on", made(rotate(t, aid, two.said, 3, []keyPair{b}, newKeyPair(t))), b, 409},
		{"an interaction at an interaction's place", "interactions only", saying(t, aid, icp.said, 1, "other"), a, 409},
		{"an interaction at a rotation's place", "rotated at 1", one, a, 409},
		{"a rotation by the current key", "interactions only", rot, a, 400},
		{"a rotation to a key not committed to", "interactions only", made(rotate(t, aid, icp.said, 1, []keyPair{stranger}, c)), stranger, 400},
		{"a rotation that follows another event", "interactions only", made(rotate(t, aid, one.said, 1, []keyPair{b}, c)), b, 409},
		{"a rotation at the inception's place", "interactions only", icp, stranger, 400},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := startWitness(t, t.TempDir())
			for i, e := range history[x.holds] {
				wantStatus(t, postEvent(t, w.router, aid, e.raw, e.by.priv), 200, fmt.Sprintf("event %d", i))
			}
			before := getLog(t, w.router, aid).KEL
			rec := postEvent(t, w.router, aid, x.event.raw, x.by.priv)
			wantStatus(t, rec, x.code, x.name)
			if x.code == 409 {
				placeIsTaken(t, rec, x.name)
			}
			if strings.Contains(rec.Body.String(), w.srv.Identity.CESRSignature([]byte(x.event.said))) {
				t.Fatal("the refusal carries a receipt")
			}
			w.restart()
			was, _ := json.Marshal(before)
			is, _ := json.Marshal(getLog(t, w.router, aid).KEL)
			if !bytes.Equal(was, is) {
				t.Fatalf("the log held changed:\n%s\n%s", was, is)
			}
			if gone, _ := w.srv.Store.SupersededEvents(aid); len(gone) != 0 {
				t.Fatalf("%d events were replaced", len(gone))
			}
		})
	}
}

// A delegated rotation at a held place is refused, as keri-go's Admit refuses it:
// whether it may replace anything turns on the delegator's log.
func TestADelegatedRotationAtAHeldPlaceIsRefused(t *testing.T) {
	router, _ := hexWorld(t)
	cur, next := newKeyPair(t), newKeyPair(t)
	delegator, _ := incept(t, router, "1", newKeyPair(t))
	dip, err := keri.BuildDelegatedInception(keri.DelegationInput{Delegator: delegator, Keys: pubs(cur), NextDigests: digs(next)})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(dip)
	aid := ev.Identifier
	wantStatus(t, postEvent(t, router, aid, dip, cur.priv), 200, "the delegated inception")
	wantStatus(t, postEvent(t, router, aid, saying(t, aid, ev.SAID, 1, "one").raw, cur.priv), 200, "an interaction")
	drt, err := keri.BuildDelegatedRotation(keri.DelegationInput{Prefix: aid, PriorSAID: ev.SAID, SN: 1,
		Keys: pubs(next), NextDigests: digs(newKeyPair(t))})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, postEvent(t, router, aid, drt, next.priv), 409, "a delegated rotation at the interaction's place")
	plain, _ := rotate(t, aid, ev.SAID, 1, []keyPair{next}, newKeyPair(t))
	wantStatus(t, postEvent(t, router, aid, plain, next.priv), 400, "a plain rotation of a delegated identity")
}

// A log this witness cannot verify whole replaces nothing: here an event held
// from before the published bytes were kept.
func TestALogThatCannotBeVerifiedIsNotReplaced(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	one := saying(t, aid, icp.said, 1, "one")
	var parsed map[string]interface{}
	json.Unmarshal(one.raw, &parsed)
	if _, _, err := w.srv.Store.AcceptEvent(aid, 1, parsed, "", ""); err != nil {
		t.Fatal(err)
	}
	rot, _ := rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t))
	wantStatus(t, postEvent(t, w.router, aid, rot, b.priv), 409, "a rotation over an event that cannot be verified")
	w.tipIs(aid, 1, one.said, "after the refusal")
}

// Nor does one with an empty place and events after it, as an older version could
// leave: the rotation is told the place is taken, and not to try again.
func TestALogWithAnEmptyPlaceIsNotReplaced(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	one := saying(t, aid, icp.said, 1, "one")
	two := saying(t, aid, one.said, 2, "two")
	three := saying(t, aid, two.said, 3, "three")
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	wantStatus(t, postEvent(t, w.router, aid, one.raw, a.priv), 200, "an interaction")
	var parsed map[string]interface{}
	json.Unmarshal(three.raw, &parsed)
	if _, _, err := w.srv.Store.AcceptEvent(aid, 3, parsed, "", ""); err != nil {
		t.Fatal(err)
	}
	rot, _ := rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t))
	placeIsTaken(t, postEvent(t, w.router, aid, rot, b.priv), "a rotation below an empty place")
	w.tipIs(aid, 1, one.said, "after the refusal")
}

// A recovery rotation this witness refused before it could take one is kept as a
// conflict. Sent again it is taken, and neither it nor an interaction of the
// replaced end is served as a second history any more. A conflicting rotation
// still is: two rotations at one place are two histories.
func TestARecoverySettlesTheConflictsItReplacesAndNoOthers(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	one, other := saying(t, aid, icp.said, 1, "one"), saying(t, aid, icp.said, 1, "other")
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	wantStatus(t, postEvent(t, w.router, aid, one.raw, a.priv), 200, "an interaction")
	wantStatus(t, postEvent(t, w.router, aid, other.raw, a.priv), 409, "another at its place")
	rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	refusedBefore := func(e madeEvent) {
		t.Helper()
		if err := w.srv.Store.KeepConflicting(aid, 1, e.said, base64.StdEncoding.EncodeToString(e.raw),
			cesrSig(ed25519.Sign(b.priv, e.raw))); err != nil {
			t.Fatal(err)
		}
	}
	refusedBefore(rot)
	served := func(when string, want ...madeEvent) {
		t.Helper()
		log := getLog(t, w.router, aid)
		got := map[interface{}]bool{}
		for _, c := range log.Conflicting {
			got[c["said"]] = true
		}
		for _, e := range want {
			if !got[e.said] {
				t.Fatalf("%s: %s is not served as a second history", when, e.said)
			}
		}
		if len(got) != len(want) || rivalFlagAt(t, w.router, aid, "1") != (len(want) > 0) {
			t.Fatalf("%s: %d conflicts served, want %d", when, len(got), len(want))
		}
	}
	served("before the recovery", other, rot)
	w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the rotation sent again")
	served("after the recovery")

	second := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	wantStatus(t, postEvent(t, w.router, aid, second.raw, b.priv), 409, "a second rotation at the place")
	w.restart()
	served("after a second rotation", second)

	// The same where both rotations had been refused before the recovery.
	w = startWitness(t, t.TempDir())
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	wantStatus(t, postEvent(t, w.router, aid, one.raw, a.priv), 200, "an interaction")
	refusedBefore(rot)
	refusedBefore(second)
	w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "one of the rotations sent again")
	served("after the recovery, with another rotation refused before it", second)
}

// Two holders of one key sign different interactions at one place, and each
// races to three witnesses of which two must receipt. A rotation follows one of
// the two. Whatever order each witness sees, and restarted between any two
// events, at most one interaction has two receipts, and the rotation has two
// exactly where the interaction it follows does. A rotation straight after the
// newest establishment event is then taken by the witnesses that hold
// interactions only, and refused by those that receipted the first rotation.
func TestTwoInteractionsRacingToThreeWitnessesLeaveOneHistory(t *testing.T) {
	aid, icp, a, b := anIdentity(t)
	before := saying(t, aid, icp.said, 1, "before")
	left, right := saying(t, aid, before.said, 2, "left"), saying(t, aid, before.said, 2, "right")
	follows := made(rotate(t, aid, left.said, 3, []keyPair{b}, newKeyPair(t)))
	recovery := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	for order := 0; order < 8; order++ {
		t.Run(fmt.Sprintf("order %03b", order), func(t *testing.T) {
			got := map[string]int{}
			var witnesses []*aKeptWitness
			for i := 0; i < 3; i++ {
				w := startWitness(t, t.TempDir())
				witnesses = append(witnesses, w)
				send := func(e madeEvent, by keyPair) bool {
					rec := postEvent(t, w.router, aid, e.raw, by.priv)
					w.restart()
					return rec.Code == http.StatusOK
				}
				if !send(icp, a) || !send(before, a) {
					t.Fatal("the log before the race was refused")
				}
				race := []madeEvent{left, right}
				if order>>i&1 == 1 {
					race[0], race[1] = right, left
				}
				receipted := map[string]bool{}
				for round := 0; round < 2; round++ { // sent again, nothing changes
					for _, e := range race {
						ok := send(e, a)
						if round == 1 && ok != receipted[e.said] {
							t.Fatalf("witness %d answered an event differently the second time", i)
						}
						receipted[e.said] = ok
					}
					ok := send(follows, b)
					if round == 1 && ok != receipted[follows.said] {
						t.Fatalf("witness %d answered the rotation differently the second time", i)
					}
					receipted[follows.said] = ok
				}
				for said, ok := range receipted {
					if ok {
						got[said]++
					}
				}
			}
			l, r := got[left.said] >= 2, got[right.said] >= 2
			if l == r || (got[follows.said] >= 2) != l {
				t.Fatalf("receipts: left %d, right %d, the rotation %d", got[left.said], got[right.said], got[follows.said])
			}
			// The recovery replaces interactions; it does not replace the rotation.
			for i, w := range witnesses {
				tookRotation := order>>i&1 == 0
				rec := postEvent(t, w.router, aid, recovery.raw, b.priv)
				if tookRotation {
					wantStatus(t, rec, 409, "a recovery below a rotation held")
					w.tipIs(aid, 3, follows.said, "after the recovery was refused")
				} else {
					w.receiptIn(rec, recovery, "the recovery")
					w.tipIs(aid, 1, recovery.said, "after the recovery")
				}
			}
		})
	}
}

// Witnesses that took different interactions at one place agree again once the
// owner's recovery rotation reaches them, and each keeps what it had receipted.
func TestARecoveryBringsWitnessesThatDisagreedToOneLog(t *testing.T) {
	aid, icp, a, b := anIdentity(t)
	left, right := saying(t, aid, icp.said, 1, "left"), saying(t, aid, icp.said, 1, "right")
	recovery := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	for _, took := range []madeEvent{left, right, left} {
		w := startWitness(t, t.TempDir())
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		wantStatus(t, postEvent(t, w.router, aid, took.raw, a.priv), 200, "the interaction it saw first")
		w.receiptIn(postEvent(t, w.router, aid, recovery.raw, b.priv), recovery, "the recovery")
		w.restart()
		w.tipIs(aid, 1, recovery.said, "after the recovery")
		if gone, _ := w.srv.Store.SupersededEvents(aid); len(gone) != 1 || gone[0].SAID != took.said {
			t.Fatalf("the interaction it had receipted is not kept: %+v", gone)
		}
	}
}

// A log that went on after its recovery reaches a witness that still holds the
// replaced interactions. An Identity Agent sends the event at the witness's tip
// first, and goes back to the rotation only if it is told the place is taken.
// The later events are answered so, nothing is kept of them, and once the
// rotation is taken they follow.
func TestALaterEventOfARecoveredLogIsToldThePlaceIsTaken(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	one := saying(t, aid, icp.said, 1, "one")
	two := saying(t, aid, one.said, 2, "two")
	three := saying(t, aid, two.said, 3, "three")
	for _, e := range []madeEvent{icp, one, two, three} {
		wantStatus(t, postEvent(t, w.router, aid, e.raw, a.priv), 200, "the log")
	}
	rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	two2 := saying(t, aid, rot.said, 2, "two after the recovery")
	three2 := saying(t, aid, two2.said, 3, "three after the recovery")
	for _, e := range []madeEvent{three2, two2} {
		placeIsTaken(t, postEvent(t, w.router, aid, e.raw, b.priv), "an event after a rotation not seen")
	}
	if log := getLog(t, w.router, aid); len(log.Conflicting) != 0 {
		t.Fatalf("an event that could not be verified was kept: %v", log.Conflicting)
	}
	w.tipIs(aid, 3, three.said, "before the rotation")
	for _, e := range []madeEvent{rot, two2, three2} {
		w.receiptIn(postEvent(t, w.router, aid, e.raw, b.priv), e, "the recovered log")
	}
	w.tipIs(aid, 3, three2.said, "after the recovered log")
}

// stalled is a client that never reads its answer.
type stalled struct {
	http.ResponseWriter
	writing chan struct{}
	release chan struct{}
}

func (s *stalled) Write(b []byte) (int, error) {
	close(s.writing)
	<-s.release
	return len(b), nil
}

// Nobody holds up an owner's recovery by not reading an answer about their
// identity: nothing waits on another request.
func TestAClientThatDoesNotReadItsAnswerHoldsUpNobody(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	one := saying(t, aid, icp.said, 1, "one")
	wantStatus(t, postEvent(t, w.router, aid, one.raw, a.priv), 200, "an interaction")

	s := &stalled{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		body, _ := json.Marshal(map[string]interface{}{"aid": aid, "cesr_signature": "junk",
			"event_b64": base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"t":"ixn","i":%q,"s":"<"}`, aid)))})
		w.srv.handleWitnessEvent(s, httptest.NewRequest(http.MethodPost, "/witness/event", bytes.NewReader(body)))
	}()
	<-s.writing
	answered := make(chan *httptest.ResponseRecorder, 1)
	rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	go func() { answered <- postEvent(t, w.router, aid, rot.raw, b.priv) }()
	select {
	case rec := <-answered:
		w.receiptIn(rec, rot, "the recovery")
	case <-time.After(10 * time.Second):
		t.Error("the owner's recovery waited for a stranger to read an answer")
	}
	close(s.release)
	<-gone
}

// Whoever has the current key keeps adding interactions while the owner's
// recovery arrives. It is taken the first time it is sent, whatever was added
// between its being judged and stored.
func TestInteractionsAddedMeanwhileDoNotStopARecovery(t *testing.T) {
	aid, icp, a, b := anIdentity(t)
	added := []madeEvent{saying(t, aid, icp.said, 1, "1")}
	for sn := 2; sn <= 25; sn++ {
		added = append(added, saying(t, aid, added[sn-2].said, sn, fmt.Sprint(sn)))
	}
	for round := 0; round < 12; round++ {
		w := startWitness(t, t.TempDir())
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		started, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for i, e := range added {
				postEvent(t, w.router, aid, e.raw, a.priv)
				if i == round/2 {
					close(started)
				}
			}
		}()
		if round%2 == 1 {
			<-started
		}
		rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
		w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the recovery")
		<-done
		w.tipIs(aid, 1, rot.said, "after the recovery")
	}
}

// The recovery and the first interaction reach the same free place at once.
// Whichever is stored first, the recovery is taken at its first sending: an
// interaction that takes the place after it was judged is judged against again.
func TestARecoveryIsTakenThoughAnInteractionTakesItsPlaceFirst(t *testing.T) {
	w := startWitness(t, t.TempDir())
	w.srv.lim = newIPLimiter(1<<30, time.Minute)
	for round := 0; round < 60; round++ {
		aid, icp, a, b := anIdentity(t)
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		one := saying(t, aid, icp.said, 1, "one")
		rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
		start, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			<-start
			postEvent(t, w.router, aid, one.raw, a.priv)
		}()
		close(start)
		w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the recovery")
		<-done
		w.tipIs(aid, 1, rot.said, "after the recovery")
	}
}

// The owner's one recovery, sent several times at once, is taken once and every
// sender is told so. It is no conflict with itself.
func TestARecoverySentTwiceAtOnceIsNoConflictWithItself(t *testing.T) {
	w := startWitness(t, t.TempDir())
	w.srv.lim = newIPLimiter(1<<30, time.Minute)
	for round := 0; round < 40; round++ {
		aid, icp, a, b := anIdentity(t)
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		wantStatus(t, postEvent(t, w.router, aid, saying(t, aid, icp.said, 1, "one").raw, a.priv), 200, "an interaction")
		rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
		answers := make([]*httptest.ResponseRecorder, 4)
		var wg sync.WaitGroup
		for i := range answers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				answers[i] = postEvent(t, w.router, aid, rot.raw, b.priv)
			}()
		}
		wg.Wait()
		for _, rec := range answers {
			w.receiptIn(rec, rot, "the recovery")
		}
		if n := len(getLog(t, w.router, aid).Conflicting); n != 0 || rivalFlagAt(t, w.router, aid, "1") {
			t.Fatalf("round %d: the recovery is served as %d conflicts with itself", round, n)
		}
	}
}

// An event sent while the database is busy was not judged, and its sender is told
// to send it again and not that it is refused.
func TestABusyDatabaseIsNotARefusal(t *testing.T) {
	dir := t.TempDir()
	w := startWitness(t, dir)
	aid, icp, a, b := anIdentity(t)
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	wantStatus(t, postEvent(t, w.router, aid, saying(t, aid, icp.said, 1, "one").raw, a.priv), 200, "an interaction")
	other, err := sql.Open("sqlite", filepath.Join(dir, "db", "witness-watcher.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	if _, err := other.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	wantStatus(t, postEvent(t, w.router, aid, rot.raw, b.priv), 503, "a recovery while the database is busy")
	if _, err := other.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the recovery, sent again")
}

// Whatever a log is needed for, one that cannot be read is no judgement of the
// event, and leaves nothing kept as a conflict.
func TestALogThatCannotBeReadIsNoJudgement(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	w.srv.Store.Close()
	if _, err := verifyControllerSignatures(rot.raw, []string{"0B" + strings.Repeat("A", 86)}, w.srv.publishedLog(aid), w.srv.tipOf(aid)); unread(err) == nil {
		t.Errorf("the signature check: %v", err)
	}
	if _, err := w.srv.publishedLog(aid)(1); unread(err) == nil {
		t.Errorf("the log before an event: %v", err)
	}
	if _, err := w.srv.replaces(aid, rot.raw, nil); err == nil {
		t.Error("a rotation was judged against a log that was not read")
	}
	if _, err := w.srv.onAnotherBranch(aid, rot.raw); err == nil {
		t.Error("an event's branch was judged against a log that was not read")
	}
	if _, err := w.srv.retiredByHeldRecovery(aid, 1, rot.raw); err == nil {
		t.Error("a conflict was judged against a log that was not read")
	}
	wantStatus(t, postEvent(t, w.router, aid, rot.raw, b.priv), 503, "an event")
}

// The event after a recovery arrives while the recovery is being stored. It is not
// answered that it follows another event because the log was read just before.
func TestAnEventIsNotRefusedForALogReadBeforeARecovery(t *testing.T) {
	w := startWitness(t, t.TempDir())
	w.srv.lim = newIPLimiter(1<<30, time.Minute)
	for round := 0; round < 60; round++ {
		aid, icp, a, b := anIdentity(t)
		c := newKeyPair(t)
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		wantStatus(t, postEvent(t, w.router, aid, saying(t, aid, icp.said, 1, "one").raw, a.priv), 200, "an interaction")
		rot := made(rotate(t, aid, icp.said, 1, []keyPair{b}, c))
		after := saying(t, aid, rot.said, 2, "after")
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; n < 4; n++ {
					if rec := postEvent(t, w.router, aid, after.raw, b.priv); strings.Contains(rec.Body.String(), errAnotherPrior.Error()) {
						t.Errorf("round %d: %d %s", round, rec.Code, rec.Body)
					}
				}
			}()
		}
		w.receiptIn(postEvent(t, w.router, aid, rot.raw, b.priv), rot, "the recovery")
		wg.Wait()
		w.receiptIn(postEvent(t, w.router, aid, after.raw, b.priv), after, "the event after it")
	}
}

// Two events in a row reach the witness together. Whichever is judged first, the
// second is not left waiting for a first that has already arrived.
func TestAnEventDoesNotWaitForOneThatHasArrived(t *testing.T) {
	w := startWitness(t, t.TempDir())
	w.srv.lim = newIPLimiter(1<<30, time.Minute)
	for round := 0; round < 60; round++ {
		aid, icp, a, _ := anIdentity(t)
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		one := saying(t, aid, icp.said, 1, "one")
		two := saying(t, aid, one.said, 2, "two")
		var wg sync.WaitGroup
		for _, e := range []madeEvent{two, one} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				postEvent(t, w.router, aid, e.raw, a.priv)
			}()
		}
		wg.Wait()
		w.tipIs(aid, 2, two.said, "both sent")
	}
}

// What the digest answer says of a log is all true at one moment: the digest of
// a branch with its conflicts, or that of the recovered log with none.
func TestADigestAnswerIsOfOneMoment(t *testing.T) {
	aid, icp, a, b := anIdentity(t)
	one, other := saying(t, aid, icp.said, 1, "one"), saying(t, aid, icp.said, 1, "other")
	for round := 0; round < 8; round++ {
		w := startWitness(t, t.TempDir())
		wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
		wantStatus(t, postEvent(t, w.router, aid, one.raw, a.priv), 200, "an interaction")
		wantStatus(t, postEvent(t, w.router, aid, other.raw, a.priv), 409, "another at its place")
		before, _ := w.srv.Store.Observation(aid, 1)
		if !before.RivalAtOrBelow {
			t.Fatal("no rival before the recovery")
		}
		w.srv.lim = newIPLimiter(1<<30, time.Minute)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					rec := httptest.NewRecorder()
					w.srv.handleKelDigest(rec, httptest.NewRequest(http.MethodGet, "/public/kel-digest?aid="+aid+"&seq=1", nil))
					var out struct {
						Digest string `json:"digest"`
						Rival  bool   `json:"rival_at_or_below"`
					}
					json.Unmarshal(rec.Body.Bytes(), &out)
					if (out.Digest == before.Digest) != out.Rival {
						t.Errorf("the answer mixes two moments: %s", rec.Body)
						return
					}
				}
			}()
		}
		rot, _ := rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t))
		wantStatus(t, postEvent(t, w.router, aid, rot, b.priv), 200, "the recovery")
		close(stop)
		wg.Wait()
	}
}

// A controller cannot hide a second rotation behind many conflicting
// interactions, which a later recovery settles.
func TestManyConflictingInteractionsLeaveRoomForASecondRotation(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, b := anIdentity(t)
	c := newKeyPair(t)
	first := made(rotate(t, aid, icp.said, 1, []keyPair{b}, c))
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	wantStatus(t, postEvent(t, w.router, aid, first.raw, b.priv), 200, "the first rotation")
	for i := 0; i < 40; i++ {
		code := 409
		if i == 0 {
			code = 200
		}
		wantStatus(t, postEvent(t, w.router, aid, saying(t, aid, first.said, 2, fmt.Sprint(i)).raw, b.priv), code, "an interaction at 2")
	}
	if n := len(getLog(t, w.router, aid).Conflicting); n != 32 {
		t.Fatalf("%d conflicting interactions kept, want the bound of 32", n)
	}
	second := made(rotate(t, aid, icp.said, 1, []keyPair{b}, newKeyPair(t)))
	placeIsTaken(t, postEvent(t, w.router, aid, second.raw, b.priv), "a second rotation at 1")
	recovery := made(rotate(t, aid, first.said, 2, []keyPair{c}, newKeyPair(t)))
	w.receiptIn(postEvent(t, w.router, aid, recovery.raw, c.priv), recovery, "a recovery at 2")
	log := getLog(t, w.router, aid)
	if len(log.Conflicting) != 1 || log.Conflicting[0]["said"] != second.said || !rivalFlagAt(t, w.router, aid, "1") {
		t.Fatalf("the second rotation is not served: %d conflicts", len(log.Conflicting))
	}
	// What was settled takes no room any more.
	wantStatus(t, postEvent(t, w.router, aid, saying(t, aid, recovery.said, 3, "x").raw, c.priv), 200, "an interaction at 3")
	placeIsTaken(t, postEvent(t, w.router, aid, saying(t, aid, recovery.said, 3, "y").raw, c.priv), "another at 3")
	if n := len(getLog(t, w.router, aid).Conflicting); n != 2 {
		t.Fatalf("%d conflicts served, want the rotation and the new interaction", n)
	}
}

// A sequence number no log reaches is refused, not worked with.
func TestASequenceNumberNoLogReachesIsRefused(t *testing.T) {
	w := startWitness(t, t.TempDir())
	aid, icp, a, _ := anIdentity(t)
	wantStatus(t, postEvent(t, w.router, aid, icp.raw, a.priv), 200, "the inception")
	for _, s := range []string{"80000000", "8000000000000001", "ffffffffffffffff"} {
		raw := bytes.Replace(saying(t, aid, icp.said, 1, "one").raw, []byte(`"s":"1"`), []byte(`"s":"`+s+`"`), 1)
		wantStatus(t, postEvent(t, w.router, aid, raw, a.priv), 400, "an event at "+s)
	}
}

// Many rotations and interactions arriving together leave one history: one of the
// rotations is receipted and no other, and the log held verifies from its start.
func TestRotationsArrivingTogetherLeaveOneReceipted(t *testing.T) {
	aid, icp, a, b := anIdentity(t)
	one := saying(t, aid, icp.said, 1, "one")
	two := saying(t, aid, one.said, 2, "two")
	three := saying(t, aid, two.said, 3, "three")
	for round := 0; round < 10; round++ {
		w := startWitness(t, t.TempDir())
		for _, e := range []madeEvent{icp, one, two} {
			wantStatus(t, postEvent(t, w.router, aid, e.raw, a.priv), 200, "the log")
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		rotations := 0
		post := func(e madeEvent, by keyPair, rotation bool) {
			defer wg.Done()
			rec := postEvent(t, w.router, aid, e.raw, by.priv)
			mu.Lock()
			defer mu.Unlock()
			if rec.Code >= 500 {
				t.Errorf("an event was answered %d: %s", rec.Code, rec.Body)
			}
			if rec.Code == http.StatusOK && rotation {
				rotations++
			}
		}
		for i := 0; i < 6; i++ {
			wg.Add(2)
			prior, sn := icp.said, 1
			if i%2 == 1 {
				prior, sn = one.said, 2
			}
			go post(made(rotate(t, aid, prior, sn, []keyPair{b}, newKeyPair(t))), b, true)
			go post(three, a, false)
		}
		wg.Wait()
		if rotations != 1 {
			t.Fatalf("%d rotations from one establishment event were receipted", rotations)
		}
		tip, _, _ := w.srv.Store.UnbrokenTip(aid)
		held, err := w.srv.Store.PublishedLogBefore(aid, tip+1)
		if err != nil {
			t.Fatal(err)
		}
		log, err := keri.ValidateSignedKEL(messagesOf(held))
		if err != nil || log.State().Ilk() != "rot" {
			t.Fatalf("the log left does not verify, or does not end at the rotation: %v", err)
		}
	}
}
