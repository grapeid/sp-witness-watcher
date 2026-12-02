package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	"github.com/go-chi/chi/v5"

	"github.com/grapeid/sp-witness-watcher/internal/store"
)

// A witness's live, signed answers about itself: the key state notice (KERI's
// reply /ksn/{witness}) saying how far it holds an identity's key log, and its
// location (KERI's /loc/scheme reply) saying where it is reached.
//
// An Identity Agent asks for the notice whenever it has to know whether a key
// log is the whole history: when it checks a claim another party presents, and
// when it restores an identity and has to take the newest log its witnesses
// hold. It believes the notice only because it is dated now and signed with
// this witness's key; the key log served beside it is anybody's typing. Both
// replies are built and signed by witnessproto, the one place a witness, a
// watcher and an Identity Agent all read them, so what this service answers is
// byte for byte what an Identity Agent acting as a witness answers.

// headerInception carries, base64url without padding, the inception event of
// the log a read asks about. It is the Identity Agent core's
// witness.HeaderInception, which every read of a notice sends.
const headerInception = "X-Inception-Event"

// maxInceptionHeader bounds what is read from headerInception. It is the core's
// bound, so anything the core sends is read.
const maxInceptionHeader = 8 << 10

// maxIdentifierLength bounds the identifier a notice is asked about. A KERI
// identifier is 44 characters; the bound only stops this witness signing a
// notice about an arbitrarily long string.
const maxIdentifierLength = 256

// keyStateSigner signs a reply with this witness's key, as witnessproto asks.
func (s *Server) keyStateSigner(text string) (string, string, error) {
	return s.Identity.AID, s.Identity.CESRSignature([]byte(text)), nil
}

// answerOnlyToThisAsker marks an answer that depends on who asked (a read that
// presents the inception is answered from what is held, any other as for a log
// not held) as not to be kept by a cache and handed to somebody else.
func answerOnlyToThisAsker(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", headerInception)
}

// mayReadByInception is whether req presents the inception event of aid's log
// exactly as this witness holds it, and, when it does, that log as held. It
// is the rule an Identity Agent acting as a witness reads by (witness.MayRead
// in the core). Only somebody the controller
// gave the log to can reproduce its inception, and that reader learns only
// that this witness holds a log it already holds the start of. Anybody else is
// answered exactly as though nothing were held, so a stranger learns nothing
// from the answer about whom this witness witnesses.
//
// A held log that cannot be read is an error, never "nothing held": this witness
// signs what it answers, and must not sign that it holds nothing for a log it
// holds but could not read.
//
// The core also answers the identity itself, or the one it is delegated from,
// when it signs the read. No Identity Agent signs a read of a key state notice
// (it signs only reads under /witness/kel/), so that proof is not read here.
func (s *Server) mayReadByInception(aid string, req *http.Request) ([]store.HeldEvent, bool, error) {
	h := req.Header.Get(headerInception)
	if aid == "" || h == "" || len(h) > maxInceptionHeader {
		return nil, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return nil, false, nil
	}
	var presented map[string]interface{}
	if json.Unmarshal(raw, &presented) != nil {
		return nil, false, nil
	}
	if t, _ := presented["t"].(string); t != "icp" && t != "dip" {
		return nil, false, nil
	}
	held, err := s.Store.UnbrokenLog(aid)
	if err != nil {
		return nil, false, err
	}
	if len(held) == 0 || !sameInception(raw, presented, held[0]) {
		return nil, false, nil
	}
	return held, true, nil
}

// sameInception is whether the presented inception, raw and parsed, is the
// one held.
func sameInception(raw []byte, presented map[string]interface{}, held store.HeldEvent) bool {
	// The bytes are compared with the bytes the controller published. Only an
	// inception held from before this witness kept the bytes is compared by its
	// parsed fields, as the core does.
	if held.RawB64 != "" {
		b, err := base64.StdEncoding.DecodeString(held.RawB64)
		return err == nil && bytes.Equal(raw, b)
	}
	var parsed map[string]interface{}
	_ = json.Unmarshal([]byte(held.EventJSON), &parsed)
	return parsed != nil && reflect.DeepEqual(presented, parsed)
}

// handleWitnessKeyState answers how far this witness holds an identity's key
// log as a KERI key state notice, dated now and signed with this witness's key.
// A reader presenting the log's inception is told what is held; anybody else
// is told, signed all the same, that nothing is, so the two cannot be told
// apart. It is the core's handleWitnessKeyState, answered from this service's
// store.
func (s *Server) handleWitnessKeyState(w http.ResponseWriter, r *http.Request) {
	answerOnlyToThisAsker(w)
	if !s.lim.allow(clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	aid := chi.URLParam(r, "aid")
	if aid == "" || len(aid) > maxIdentifierLength {
		writeErr(w, http.StatusBadRequest, "not an identifier")
		return
	}
	held, mayRead, err := s.mayReadByInception(aid, r)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "the key state could not be read")
		return
	}
	// The headers a browser needs to hand the answer to a page go only on a
	// read that presents the inception, as the core's do. A refused read
	// carries none, so a page cannot tell a log not held from one not shown.
	if mayRead {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	rec := witnessproto.NoKeyState(aid)
	if mayRead {
		logged := make([]witnessproto.LoggedEvent, len(held))
		for i, e := range held {
			logged[i] = witnessproto.LoggedEvent{SequenceNum: e.SequenceNum, RawBytesB64: e.RawB64, StoredAt: e.ReceivedAt}
		}
		if rec, err = witnessproto.KeyStateRecordOf(aid, logged); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "the key state could not be stated: "+err.Error())
			return
		}
	}
	ans, err := witnessproto.SignedKeyStateNotice(s.Identity.AID, rec, time.Now(), s.keyStateSigner)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "the key state notice could not be signed")
		return
	}
	jsonOK(w, ans)
}

// handleKeyStatePreflight answers a browser's question whether a page may send
// the inception header to the notice route. It is the same for every
// identifier, held or not, so it tells nobody whom this witness witnesses; the
// proof is judged on the read itself.
func handleKeyStatePreflight(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	h.Set("Access-Control-Allow-Headers", headerInception)
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

// ownWitnessAddress is where this witness knows itself to be reached: the
// operator's WW_WITNESS_PUBLIC_URL, and nothing else. The address a request
// says it was sent to is whatever its sender wrote, and a witness that signed
// that would hand out its signature over any address.
func ownWitnessAddress() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("WW_WITNESS_PUBLIC_URL")), "/")
}

// handleWitnessLocation serves this witness's own /loc/scheme reply: the
// address it is reached at, signed with its key. It answers only for its own
// key, so what it says cannot be a statement about anybody else, and only when
// the operator has said where it is reached. Otherwise it answers as the core
// does for a location it cannot give, and an Identity Agent asks at the
// address it already has.
func (s *Server) handleWitnessLocation(w http.ResponseWriter, r *http.Request) {
	if !s.lim.allow(clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	url := ownWitnessAddress()
	if chi.URLParam(r, "key") != s.Identity.AID || url == "" {
		writeErr(w, http.StatusNotFound, "no location is given for that key")
		return
	}
	ans, err := witnessproto.SignedWitnessLocation(s.Identity.AID, url, time.Now(), s.keyStateSigner)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "the location could not be signed: "+err.Error())
		return
	}
	jsonOK(w, ans)
}
