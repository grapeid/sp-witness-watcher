package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
)

// An Identity Agent counts a witness's receipts from the copy of the log the
// witness shows it. A restored identity whose only witness is this service was
// told, for ever, that its rotation was held by 1 of 1 witnesses and 1 must
// hold it: the log came back without the receipts the witness had issued.
func TestEveryEventServedCarriesThisWitnessesReceiptAVerifierAccepts(t *testing.T) {
	srv, router := aWitness(t)
	c := newController(t)
	c.interact(t)
	witnessed(t, router, c)

	for _, prefix := range []string{"", "/api"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, prefix+"/witness/kel/"+c.aid, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: %d %s", prefix, rec.Code, rec.Body.String())
		}
		var out struct {
			KEL []map[string]interface{} `json:"kel"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.KEL) != len(c.log) {
			t.Fatalf("%q: %d events served, want %d", prefix, len(out.KEL), len(c.log))
		}
		for i, ev := range out.KEL {
			checkReceipt(t, srv, ev["witness_receipts"], c.log[i], c.said[i], prefix+" event "+strconv.Itoa(i))
		}
	}

	for i := range c.log {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/witness/kel/"+c.aid+"/event/"+strconv.Itoa(i), nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("event %d: %d %s", i, rec.Code, rec.Body.String())
		}
		var one map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &one); err != nil {
			t.Fatal(err)
		}
		checkReceipt(t, srv, one["witness_receipts"], c.log[i], c.said[i], "the single event "+strconv.Itoa(i))
	}
}

func checkReceipt(t *testing.T, srv *Server, field interface{}, raw []byte, said, where string) {
	t.Helper()
	list, _ := field.([]interface{})
	if len(list) != 1 {
		t.Fatalf("%s: want this witness's one receipt, got %v", where, field)
	}
	m, _ := list[0].(map[string]interface{})
	w, _ := m["witness"].(string)
	sig, _ := m["cesr_signature"].(string)
	if w != srv.Identity.AID {
		t.Fatalf("%s: the receipt names %q, not this witness %q", where, w, srv.Identity.AID)
	}
	if err := witnessproto.VerifyEventReceipt(w, raw, said, sig, nil); err != nil {
		t.Fatalf("%s: the receipt does not verify as an Identity Agent checks it: %v", where, err)
	}
	if err := witnessproto.VerifyEventReceipt(w, raw, said+"x", sig, nil); err == nil {
		t.Fatalf("%s: the receipt verified for another event", where)
	}
}

