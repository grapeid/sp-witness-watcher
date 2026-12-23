package api

import (
	"encoding/base64"
	"errors"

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

// Events of one identity may arrive together, and none waits for another: nobody
// can hold up an owner's recovery by sending something else. An event is judged
// against the log as it was read, and what that judgement rests on is checked
// again in the transaction that stores it (store.Supersede, store.AcceptEvent).

// replaces judges an event at a place this witness already holds another event
// at, against the whole log held: true when it is a recovery rotation that
// replaces the interactions from its place on. A log that is not held whole and
// verifiable, with no empty place, replaces nothing.
func (s *Server) replaces(aid string, raw []byte, sigs []string) bool {
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.Ilk != "rot" || ev.Identifier != aid || ev.SN == 0 {
		return false
	}
	held, err := s.Store.WholePublishedLog(aid)
	if err != nil || ev.SN >= uint64(len(held)) {
		return false
	}
	log, err := keri.ValidateSignedKEL(messagesOf(held))
	if err != nil {
		return false
	}
	msg, err := signedMessage(raw, sigs)
	if err != nil {
		return false
	}
	adm, err := log.Admit(msg)
	return err == nil && adm.Supersedes > 0
}

// accept stores a verified event at its place: replacing the interactions there
// and after when it is a recovery rotation, and otherwise as AcceptEvent does.
func (s *Server) accept(aid string, seq int, event map[string]interface{}, raw []byte, verified []string) (kelDigest string, err error) {
	rawB64, sigs := base64.StdEncoding.EncodeToString(raw), store.EncodeSignatures(verified)
	if !s.replaces(aid, raw, verified) {
		kelDigest, _, err = s.Store.AcceptEvent(aid, seq, event, rawB64, sigs)
		// An interaction can take the place between the two: a rotation is then
		// judged against it, once more, since a place taken stays taken.
		if !errors.Is(err, store.ErrConflict) || !s.replaces(aid, raw, verified) {
			return kelDigest, err
		}
	}
	return s.Store.Supersede(aid, seq, event, rawB64, sigs, s.receiptOver)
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
