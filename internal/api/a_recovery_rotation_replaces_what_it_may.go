package api

import (
	"encoding/base64"
	"hash/fnv"
	"sync"

	keri "github.com/grapeid/keri-go"

	"github.com/grapeid/sp-witness-watcher/internal/store"
)

// A rotation signed by the keys the newest establishment event committed to may
// take a place an interaction holds: that is how an identity's owner takes it
// back from whoever has its current key (KERI's superseding recovery). It
// replaces the interactions from its place to the end of the log and nothing
// else. An interaction never replaces anything, and a rotation never replaces a
// rotation, so this witness still receipts one key history only.
//
// keri-go's Admit is the judge, as it is in the Identity Agent core's own
// witness; no rule is written here. It refuses a delegated rotation at a held
// place, because whether that may replace anything turns on the delegator's log.

// eventLocks makes each identity's events be judged and stored one at a time.
// Identities share a fixed number of locks, so nobody can grow them by naming
// identities.
type eventLocks [256]sync.Mutex

func (l *eventLocks) of(aid string) *sync.Mutex {
	h := fnv.New32a()
	h.Write([]byte(aid))
	return &l[h.Sum32()%uint32(len(l))]
}

// replaces judges an event at a place this witness already holds another event
// at, against the whole log held: ok when it is a recovery rotation that
// replaces the interactions from its place on. tip and tipSAID are the end of
// the log it was judged against. A log that is not held whole and verifiable,
// or that has events past an empty place, replaces nothing.
func (s *Server) replaces(aid string, raw []byte, sigs []string) (tip int, tipSAID string, ok bool) {
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.Ilk != "rot" || ev.Identifier != aid {
		return 0, "", false
	}
	tip, tipSAID, err = s.Store.UnbrokenTip(aid)
	if err != nil || ev.SN == 0 || ev.SN > uint64(max(tip, 0)) {
		return 0, "", false
	}
	if past, err := s.Store.HoldsPast(aid, tip); err != nil || past {
		return 0, "", false
	}
	held, err := s.Store.PublishedLogBefore(aid, tip+1)
	if err != nil {
		return 0, "", false
	}
	log, err := keri.ValidateSignedKEL(messagesOf(held))
	if err != nil {
		return 0, "", false
	}
	msg, err := signedMessage(raw, sigs)
	if err != nil {
		return 0, "", false
	}
	adm, err := log.Admit(msg)
	if err != nil || adm.Supersedes == 0 {
		return 0, "", false
	}
	return tip, tipSAID, true
}

// accept stores a verified event at its place: replacing the interactions there
// and after when it is a recovery rotation, and otherwise as AcceptEvent does.
func (s *Server) accept(aid string, seq int, event map[string]interface{}, raw []byte, verified []string) (kelDigest string, err error) {
	rawB64, sigs := base64.StdEncoding.EncodeToString(raw), store.EncodeSignatures(verified)
	if tip, tipSAID, ok := s.replaces(aid, raw, verified); ok {
		return s.Store.Supersede(aid, seq, event, rawB64, sigs, tip, tipSAID, s.receiptOver)
	}
	kelDigest, _, err = s.Store.AcceptEvent(aid, seq, event, rawB64, sigs)
	return kelDigest, err
}

// receiptOver is this witness's receipt of the event said names.
func (s *Server) receiptOver(said string) (witnessAID, signature string) {
	return s.Identity.AID, s.Identity.CESRSignature([]byte(said))
}

// onAnotherBranch says whether an event that could not be verified is for a place
// this witness holds another event at, and follows another event than the one
// held before that place: it belongs to a log that parted from this one further
// down, so it cannot be judged until the rotation where they part arrives. It
// decides only how the refusal is worded: nothing is stored for such an event.
func (s *Server) onAnotherBranch(aid string, raw []byte) bool {
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.SN == 0 {
		return false
	}
	tip, _, err := s.Store.UnbrokenTip(aid)
	if err != nil || ev.SN > uint64(max(tip, 0)) {
		return false
	}
	held, err := s.Store.PublishedLogBefore(aid, int(ev.SN)+1)
	if err != nil {
		return false
	}
	at, err := keri.ParseEvent(held[ev.SN].Raw)
	if err != nil {
		return false
	}
	before, err := keri.ParseEvent(held[ev.SN-1].Raw)
	return err == nil && at.SAID != ev.SAID && before.SAID != ev.PriorSAID
}
