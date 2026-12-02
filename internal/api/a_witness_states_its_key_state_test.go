package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	"github.com/grapeid/sp-common/sign"
	"github.com/grapeid/sp-witness-watcher/internal/store"
)

// aWitness is this service's real router over a fresh store and identity.
func aWitness(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := sign.LoadOrCreateIdentity(filepath.Join(dir, "id", "service_identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(st, id)
	return srv, srv.Router()
}

// witnessed sends every event of c's log to the witness, in order.
func witnessed(t *testing.T, router http.Handler, c *controller) {
	t.Helper()
	for i, raw := range c.log {
		if rec := postSigned(t, router, c.aid, raw, cesrSig(ed25519.Sign(c.priv, raw))); rec.Code != http.StatusOK {
			t.Fatalf("event %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
}

// askKeyState asks the witness for its notice about aid at path, presenting
// the inception given (nil presents none), and returns the response.
func askKeyState(t *testing.T, router http.Handler, path string, inception []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if inception != nil {
		req.Header.Set(headerInception, base64.RawURLEncoding.EncodeToString(inception))
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// stated reads and verifies a notice the way an Identity Agent does, under the
// witness's own key.
func stated(t *testing.T, rec *httptest.ResponseRecorder, witnessKey, aid string) witnessproto.KeyState {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("the notice was not given: %d %s", rec.Code, rec.Body.String())
	}
	var ans witnessproto.SignedReply
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	ks, err := witnessproto.VerifyKeyStateNotice(ans, witnessKey, aid, time.Now())
	if err != nil {
		t.Fatalf("the notice does not verify under the witness's key: %v", err)
	}
	return ks
}

func TestAReaderPresentingTheInceptionIsToldHowFarTheLogIsHeld(t *testing.T) {
	srv, router := aWitness(t)
	c := newController(t)
	witnessed(t, router, c)

	ks := stated(t, askKeyState(t, router, "/witness/ksn/"+c.aid, c.log[0]), srv.Identity.AID, c.aid)
	if ks.SN != 0 || ks.SAID != c.said[0] {
		t.Fatalf("an inception-only log stated as %d %q, want 0 %q", ks.SN, ks.SAID, c.said[0])
	}

	c.interact(t)
	c.interact(t)
	witnessed(t, router, c)
	for _, prefix := range []string{"", "/api"} {
		ks := stated(t, askKeyState(t, router, prefix+"/witness/ksn/"+c.aid, c.log[0]), srv.Identity.AID, c.aid)
		if ks.SN != 2 || ks.SAID != c.said[2] {
			t.Fatalf("%q: a three-event log stated as %d %q, want 2 %q", prefix, ks.SN, ks.SAID, c.said[2])
		}
	}
}

func TestAnyOtherReaderIsToldNothingIsHeld(t *testing.T) {
	srv, router := aWitness(t)
	c := newController(t)
	c.interact(t)
	witnessed(t, router, c)
	stranger := newController(t)
	interaction := c.log[1]

	for name, presented := range map[string][]byte{
		"nothing presented":                nil,
		"another identity's inception":     stranger.log[0],
		"an interaction, not an inception": interaction,
		// The same fields, so equal once parsed, but not the bytes published.
		"the inception re-spaced": append([]byte(" "), c.log[0]...),
	} {
		rec := askKeyState(t, router, "/witness/ksn/"+c.aid, presented)
		ks := stated(t, rec, srv.Identity.AID, c.aid)
		if ks.SN != -1 || ks.SAID != "" {
			t.Fatalf("%s: stated %d %q to a reader who may not read the log", name, ks.SN, ks.SAID)
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s: a refused read was made readable to a page", name)
		}
	}

	for name, header := range map[string]string{
		"not base64":   "%%%",
		"not an event": base64.RawURLEncoding.EncodeToString([]byte("not json")),
		"too long":     strings.Repeat("A", maxInceptionHeader+1),
	} {
		req := httptest.NewRequest(http.MethodGet, "/witness/ksn/"+c.aid, nil)
		req.Header.Set(headerInception, header)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if ks := stated(t, rec, srv.Identity.AID, c.aid); ks.SN != -1 {
			t.Fatalf("%s: stated %d", name, ks.SN)
		}
	}
}

func TestAWitnessHoldingNothingSaysSoSigned(t *testing.T) {
	srv, router := aWitness(t)
	c := newController(t)
	ks := stated(t, askKeyState(t, router, "/witness/ksn/"+c.aid, c.log[0]), srv.Identity.AID, c.aid)
	if ks.SN != -1 || ks.SAID != "" {
		t.Fatalf("a witness holding nothing stated %d %q", ks.SN, ks.SAID)
	}
}

func TestTheNoticeIsTheWitnessesAndNobodyElses(t *testing.T) {
	srv, router := aWitness(t)
	c := newController(t)
	witnessed(t, router, c)
	rec := askKeyState(t, router, "/witness/ksn/"+c.aid, c.log[0])
	stated(t, rec, srv.Identity.AID, c.aid)

	var ans witnessproto.SignedReply
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	other, err := sign.LoadOrCreateIdentity(filepath.Join(t.TempDir(), "other.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := witnessproto.VerifyKeyStateNotice(ans, other.AID, c.aid, time.Now()); err == nil {
		t.Fatal("the notice verified under a key that is not the witness's")
	}
	if _, err := witnessproto.VerifyKeyStateNotice(ans, srv.Identity.AID, newController(t).aid, time.Now()); err == nil {
		t.Fatal("the notice verified as a notice about another identity")
	}
	if ans.WitnessAID != srv.Identity.AID {
		t.Fatalf("the notice names %q as its signer, not the witness %q", ans.WitnessAID, srv.Identity.AID)
	}
}

func TestTheNoticeIsNotKeptByACacheAndIsReadableByAPageOnlyWithTheInception(t *testing.T) {
	_, router := aWitness(t)
	c := newController(t)
	witnessed(t, router, c)
	for _, presented := range [][]byte{nil, c.log[0]} {
		rec := askKeyState(t, router, "/witness/ksn/"+c.aid, presented)
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Vary") != headerInception {
			t.Fatalf("the notice may be cached and shared: %v", rec.Header())
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); (got == "*") != (presented != nil) {
			t.Fatalf("presenting %v, a page may read: %q", presented != nil, got)
		}
	}
	pre := httptest.NewRecorder()
	router.ServeHTTP(pre, httptest.NewRequest(http.MethodOptions, "/witness/ksn/"+c.aid, nil))
	if pre.Code != http.StatusNoContent || pre.Header().Get("Access-Control-Allow-Headers") != headerInception {
		t.Fatalf("the preflight: %d %v", pre.Code, pre.Header())
	}
}

func TestANoticeAboutAnOverlongIdentifierIsRefused(t *testing.T) {
	_, router := aWitness(t)
	if rec := askKeyState(t, router, "/witness/ksn/"+strings.Repeat("E", maxIdentifierLength+1), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("an overlong identifier: %d", rec.Code)
	}
}

func TestTheNoticeAndTheLocationAreRateLimited(t *testing.T) {
	srv, router := aWitness(t)
	srv.lim = newIPLimiter(1, time.Minute)
	c := newController(t)
	if rec := askKeyState(t, router, "/witness/ksn/"+c.aid, nil); rec.Code != http.StatusOK {
		t.Fatalf("the first ask: %d", rec.Code)
	}
	if rec := askKeyState(t, router, "/witness/ksn/"+c.aid, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the notice past the limit: %d", rec.Code)
	}
	t.Setenv("WW_WITNESS_PUBLIC_URL", "https://witness.example")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/witness/loc/"+srv.Identity.AID, nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the location past the limit: %d", rec.Code)
	}
}

func TestAWatcherOnlyInstanceGivesNoNotice(t *testing.T) {
	t.Setenv("WW_ROLES", "watcher")
	_, router := aWitness(t)
	if rec := askKeyState(t, router, "/witness/ksn/"+newController(t).aid, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("a watcher-only instance answered the witness's notice: %d", rec.Code)
	}
}

func askLocation(router http.Handler, key string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/witness/loc/"+key, nil))
	return rec
}

func TestTheWitnessSaysWhereItIsReachedAsTheOperatorConfigured(t *testing.T) {
	srv, router := aWitness(t)
	t.Setenv("WW_WITNESS_PUBLIC_URL", "https://witness.example/")
	for _, prefix := range []string{"", "/api"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, prefix+"/witness/loc/"+srv.Identity.AID, nil)
		// What the request says it was sent to is not what is signed.
		req.Host = "attacker.example"
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: %d %s", prefix, rec.Code, rec.Body.String())
		}
		var ans witnessproto.SignedReply
		if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
			t.Fatal(err)
		}
		loc, err := witnessproto.VerifyWitnessLocation(ans, srv.Identity.AID)
		if err != nil {
			t.Fatalf("the location does not verify under the witness's key: %v", err)
		}
		if loc.URL != "https://witness.example" {
			t.Fatalf("the location is %q", loc.URL)
		}
	}
}

func TestNoLocationIsGivenForAnotherKeyOrWithoutAConfiguredAddress(t *testing.T) {
	srv, router := aWitness(t)
	t.Setenv("WW_WITNESS_PUBLIC_URL", "")
	if rec := askLocation(router, srv.Identity.AID); rec.Code != http.StatusNotFound {
		t.Fatalf("with no configured address: %d", rec.Code)
	}
	t.Setenv("WW_WITNESS_PUBLIC_URL", "https://witness.example")
	other, err := sign.LoadOrCreateIdentity(filepath.Join(t.TempDir(), "other.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rec := askLocation(router, other.AID); rec.Code != http.StatusNotFound {
		t.Fatalf("for another key: %d", rec.Code)
	}
	t.Setenv("WW_WITNESS_PUBLIC_URL", "ftp://witness.example")
	if rec := askLocation(router, srv.Identity.AID); rec.Code == http.StatusOK {
		t.Fatal("a location that is not http or https was signed")
	}
}

func TestALogThatCannotBeReadIsNotSignedAsEmpty(t *testing.T) {
	srv, router := aWitness(t)
	c := newController(t)
	witnessed(t, router, c)
	srv.Store.Close()
	if rec := askKeyState(t, router, "/witness/ksn/"+c.aid, c.log[0]); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a store that cannot be read answered %d: %s", rec.Code, rec.Body.String())
	}
}
