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
// verifiable, with no empty place, replaces nothing. The error is a log that
// could not be read (store.ErrUnread): then nothing was judged.
func (s *Server) replaces(aid string, raw []byte, sigs []string) (bool, error) {
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.Ilk != "rot" || ev.Identifier != aid || ev.SN == 0 {
		return false, nil
	}
	held, err := s.Store.WholePublishedLog(aid)
	if err != nil || ev.SN >= uint64(len(held)) {
		return false, unread(err)
	}
	log, err := keri.ValidateSignedKEL(messagesOf(held))
	if err != nil {
		return false, nil
	}
	msg, err := signedMessage(raw, sigs)
	if err != nil {
		return false, nil
	}
	adm, err := log.Admit(msg)
	return err == nil && adm.Supersedes > 0, nil
}

// unread is err when it says the log could not be read, and nil when it says
// something about the log.
func unread(err error) error {
	if errors.Is(err, store.ErrUnread) {
		return err
	}
	return nil
}

// accept stores a verified event at its place: replacing the interactions there
// and after when it is a recovery rotation, and otherwise as AcceptEvent does.
// Any error but store.ErrConflict and store.ErrFollowsReplaced is of the store
// and says nothing about the event.
func (s *Server) accept(aid string, seq int, event map[string]interface{}, raw []byte, verified []string) (kelDigest string, err error) {
	rawB64, sigs := base64.StdEncoding.EncodeToString(raw), store.EncodeSignatures(verified)
	replaces, err := s.replaces(aid, raw, verified)
	if err != nil {
		return "", err
	}
	if !replaces {
		var conflict error
		kelDigest, _, conflict = s.Store.AcceptEvent(aid, seq, event, rawB64, sigs)
		if !errors.Is(conflict, store.ErrConflict) {
			return kelDigest, conflict
		}
		// An interaction can take the place between the two: a rotation is then
		// judged against it, once more, since a place taken stays taken.
		if replaces, err = s.replaces(aid, raw, verified); err != nil {
			return "", err
		}
		if !replaces {
			// The same rotation, sent twice, can have replaced that interaction
			// by now: it is held, and answered so.
			if held, _, ok, herr := s.Store.EventAt(aid, seq); herr == nil && ok && held == rawB64 {
				kelDigest, _, conflict = s.Store.AcceptEvent(aid, seq, event, rawB64, sigs)
			}
			return kelDigest, conflict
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
func (s *Server) onAnotherBranch(aid string, raw []byte) (bool, error) {
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.SN == 0 {
		return false, nil
	}
	tip, _, err := s.Store.UnbrokenTip(aid)
	if err != nil || ev.SN > uint64(max(tip, 0)) {
		return false, err
	}
	held, err := s.Store.PublishedLogBefore(aid, int(ev.SN)+1)
	if err != nil {
		return false, unread(err)
	}
	at, err := keri.ParseEvent(held[ev.SN].Raw)
	if err != nil {
		return false, nil
	}
	before, err := keri.ParseEvent(held[ev.SN-1].Raw)
	return err == nil && at.SAID != ev.SAID && before.SAID != ev.PriorSAID, nil
}
