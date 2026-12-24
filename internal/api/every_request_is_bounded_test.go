package api

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// unstated hides a body's length, so it is sent in pieces.
type unstated struct{ io.Reader }

// send posts body to path, stating its length or not.
func send(router http.Handler, path string, body []byte, stated bool) *httptest.ResponseRecorder {
	var from io.Reader = bytes.NewReader(body)
	if !stated {
		from = unstated{from}
	}
	req := httptest.NewRequest(http.MethodPost, path, from)
	if !stated {
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// eventBody is the request an Identity Agent sends an event in.
func eventBody(aid string, raw []byte, sigs []string) []byte {
	b, _ := json.Marshal(map[string]interface{}{"aid": aid, "event_b64": base64.StdEncoding.EncodeToString(raw),
		"cesr_signature": sigs[0], "cesr_signatures": sigs})
	return b
}

// padded is a JSON body made n bytes long with space after it.
func padded(t *testing.T, body []byte, n int) []byte {
	t.Helper()
	if len(body) > n {
		t.Fatalf("the body is already %d bytes, over %d", len(body), n)
	}
	return append(append([]byte(nil), body...), bytes.Repeat([]byte(" "), n-len(body))...)
}

func rowsIn(t *testing.T, dir, table string) (n int) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "db", "witness-watcher.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// seals are n seals as an Identity Agent makes them: a registry's or a
// credential's event, by its identifier, place and digest.
func seals(n int) (out []json.RawMessage) {
	id := "E" + strings.Repeat("a", 43)
	for i := 0; i < n; i++ {
		out = append(out, json.RawMessage(fmt.Sprintf(`{"i":%q,"s":"%x","d":%q}`, id, i, id)))
	}
	return out
}

func keyPairs(t *testing.T, n int) (out []keyPair) {
	for i := 0; i < n; i++ {
		out = append(out, newKeyPair(t))
	}
	return out
}

func allSign(t *testing.T, raw []byte, keys []keyPair) (sigs []string) {
	for i, k := range keys {
		sigs = append(sigs, signedAt(t, k, raw, keri.SamePlace(i)))
	}
	return sigs
}

// largestHonestEvents is a log of large events: 16 owners, 20 witnesses and 100
// seals.
func largestHonestEvents(t *testing.T, delegated bool) (aid string, bodies [][]byte) {
	t.Helper()
	const owners, witnesses = 16, 20
	first, second := keyPairs(t, owners), keyPairs(t, owners)
	wit := func() (out []string) {
		for _, k := range keyPairs(t, witnesses) {
			out = append(out, "B"+k.pub[1:])
		}
		return out
	}
	old, added := wit(), wit()
	kt := json.RawMessage(fmt.Sprintf(`"%x"`, owners/2+1))
	var raw []byte
	var err error
	if delegated {
		raw, err = keri.BuildDelegatedInception(keri.DelegationInput{Delegator: "E" + strings.Repeat("d", 43),
			Keys: pubs(first...), NextDigests: digs(second...), Witnesses: old, Isith: kt, Nsith: kt, Data: seals(100)})
	} else {
		raw, err = keri.BuildInception(keri.InceptionInput{Keys: pubs(first...), NextDigests: digs(second...),
			Witnesses: old, Isith: kt, Nsith: kt, Data: seals(100), Derivation: "self-addressing"})
	}
	if err != nil {
		t.Fatal(err)
	}
	icp, _ := keri.ParseEvent(raw)
	aid = icp.Identifier
	bodies = append(bodies, eventBody(aid, raw, allSign(t, raw, first)))
	if delegated {
		return aid, bodies
	}
	rot, err := keri.BuildRotation(keri.RotationInput{Prefix: aid, PriorSAID: icp.SAID, SN: 1, Keys: pubs(second...),
		NextDigests: digs(keyPairs(t, owners)...), Isith: kt, Nsith: kt,
		PriorWitnesses: old, Cuts: old, Adds: added, Data: seals(100)})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(rot)
	bodies = append(bodies, eventBody(aid, rot, allSign(t, rot, second)))
	ixn, err := keri.BuildInteraction(keri.InteractionInput{Prefix: aid, PriorSAID: ev.SAID, SN: 2, Data: seals(100)})
	if err != nil {
		t.Fatal(err)
	}
	return aid, append(bodies, eventBody(aid, ixn, allSign(t, ixn, second)))
}

// The bound is many times a large event of an Identity Agent.
func TestTheLargestHonestEventsAreFarBelowTheBound(t *testing.T) {
	w := startWitness(t, t.TempDir())
	for _, delegated := range []bool{false, true} {
		aid, bodies := largestHonestEvents(t, delegated)
		for i, body := range bodies {
			t.Logf("delegated %v, event %d of 16 owners, 20 witnesses, 100 seals: %d bytes", delegated, i, len(body))
			if len(body)*10 > maxEventBody {
				t.Errorf("event %d is %d bytes, more than a tenth of the bound %d", i, len(body), maxEventBody)
			}
			wantStatus(t, send(w.router, "/witness/event", body, true), 200, fmt.Sprintf("event %d of %s", i, aid))
		}
	}
	id := strings.Repeat("a", 44)
	check, _ := json.Marshal(map[string]interface{}{"aid": id, "seq": 1 << 40, "digest": id, "requester": id,
		"at": time.Now().UnixMilli(), "signature": strings.Repeat("a", 88)})
	enroll, _ := json.Marshal(map[string]string{"aid": id, "controller_aid": id})
	t.Logf("a cross-check: %d bytes, an enrolment: %d bytes", len(check), len(enroll))
	if len(check) > 400 {
		t.Errorf("a cross-check is %d bytes", len(check))
	}
}

func TestABodyAtTheBoundIsTakenAndOneByteMoreIsNot(t *testing.T) {
	for _, stated := range []bool{true, false} {
		for _, prefix := range []string{"", "/api"} {
			t.Run(fmt.Sprintf("stated=%v%s", stated, prefix), func(t *testing.T) {
				dir := t.TempDir()
				w := startWitness(t, dir)
				aid, icp, a, _ := anIdentity(t)
				event := eventBody(aid, icp.raw, []string{signedAt(t, a, icp.raw, keri.SamePlace(0))})
				path := prefix + "/witness/event"
				wantStatus(t, send(w.router, path, padded(t, event, maxEventBody+1), stated), 413, "one byte over")
				if n := rowsIn(t, dir, "kel_events") + rowsIn(t, dir, "observations") + rowsIn(t, dir, "escrowed_events"); n != 0 {
					t.Fatalf("a refused body left %d rows", n)
				}
				wantStatus(t, send(w.router, path, padded(t, event, maxEventBody), stated), 200, "at the bound")
				w.tipIs(aid, 0, icp.said, "after the event at the bound")

				if prefix == "" {
					enroll := []byte(fmt.Sprintf(`{"aid":%q}`, aid))
					wantStatus(t, send(w.router, "/enroll", padded(t, enroll, maxBody+1), stated), 413, "an enrolment one byte over")
					if n := rowsIn(t, dir, "enrollments"); n != 0 {
						t.Fatalf("a refused enrolment left %d rows", n)
					}
					wantStatus(t, send(w.router, "/enroll", padded(t, enroll, maxBody), stated), 200, "an enrolment at the bound")
				}
				check := []byte(fmt.Sprintf(`{"aid":%q,"seq":0,"digest":"x"}`, aid))
				wantStatus(t, send(w.router, prefix+"/public/kel-check", padded(t, check, maxBody+1), stated), 413, "a cross-check one byte over")
				wantStatus(t, send(w.router, prefix+"/public/kel-check", padded(t, check, maxBody), stated), 200, "a cross-check at the bound")
			})
		}
	}
}

// An event that fills the bound with seals, not space, is taken and served.
func TestAnEventThatFillsTheBoundIsTakenAndServed(t *testing.T) {
	w := startWitness(t, t.TempDir())
	a, b := newKeyPair(t), newKeyPair(t)
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: pubs(a), NextDigests: digs(b), Data: seals(6500), Derivation: "self-addressing"})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	body := eventBody(ev.Identifier, raw, []string{signedAt(t, a, raw, keri.SamePlace(0))})
	if len(body) < maxEventBody*9/10 {
		t.Fatalf("the event does not fill the bound: %d", len(body))
	}
	wantStatus(t, send(w.router, "/witness/event", body, false), 200, "an event that fills the bound")
	if got := getLog(t, w.router, ev.Identifier); len(got.KEL) != 1 {
		t.Fatalf("%d events are served", len(got.KEL))
	}
}

// A compressed body is not expanded: it is read as it came.
func TestACompressedBodyIsNotExpanded(t *testing.T) {
	dir := t.TempDir()
	w := startWitness(t, dir)
	var small bytes.Buffer
	z := gzip.NewWriter(&small)
	fmt.Fprintf(z, `{"aid":%q}%s`, strings.Repeat("E", 44), strings.Repeat(" ", 8<<20))
	z.Close()
	if small.Len() > maxBody {
		t.Fatalf("the compressed body is %d bytes", small.Len())
	}
	req := httptest.NewRequest(http.MethodPost, "/enroll", &small)
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	wantStatus(t, rec, 400, "a compressed body")
	if n := rowsIn(t, dir, "enrollments"); n != 0 {
		t.Fatalf("a compressed body left %d rows", n)
	}
}

// endless is a body that never ends, and counts what was read of it.
type endless struct {
	start string
	read  int64
}

func (e *endless) Read(p []byte) (int, error) {
	if e.read > 64<<20 {
		return 0, fmt.Errorf("read %d bytes of a body without end", e.read)
	}
	n := copy(p, e.start)
	e.start = e.start[n:]
	for i := n; i < len(p); i++ {
		p[i] = 'A'
	}
	e.read += int64(len(p))
	return len(p), nil
}

// Every route is found by asking the router, so one added later is held to the
// same.
func TestNoRouteReadsMoreThanItsBound(t *testing.T) {
	w := startWitness(t, t.TempDir())
	router := w.srv.Router()
	var gotten int
	var gotErr error
	router.Post("/a/route/added/later", func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		gotten, gotErr = len(b), err
	})
	routes := 0
	err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes++
		path := strings.NewReplacer("{aid}", strings.Repeat("E", 44), "{key}", strings.Repeat("B", 44), "{sn}", "0").Replace(route)
		limit := int64(maxBody)
		if strings.HasSuffix(route, "/witness/event") {
			limit = maxEventBody
		}
		// Stated: refused before any of it is read.
		body := &endless{start: `{"aid":"`}
		req := httptest.NewRequest(method, path, body)
		req.ContentLength = limit + 1
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != 413 || body.read != 0 {
			t.Errorf("%s %s: a body one byte over is answered %d after %d bytes", method, route, rec.Code, body.read)
		}
		// Not stated: read no further than the bound.
		body = &endless{start: `{"aid":"`}
		req = httptest.NewRequest(method, path, body)
		req.ContentLength = -1
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if body.read > limit+1 {
			t.Errorf("%s %s read %d bytes, over its bound %d", method, route, body.read, limit)
		}
		if method == http.MethodPost && route != "/a/route/added/later" && rec.Code != 413 {
			t.Errorf("%s %s: a body without end is answered %d", method, route, rec.Code)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if routes < 20 {
		t.Fatalf("only %d routes were found", routes)
	}
	if gotten != maxBody || gotErr == nil {
		t.Fatalf("a route added later was given %d bytes, %v", gotten, gotErr)
	}
}

func TestOnlyIdentifiersAreEnrolled(t *testing.T) {
	dir := t.TempDir()
	w := startWitness(t, dir)
	good := strings.Repeat("E", 44)
	for _, bad := range []string{strings.Repeat("E", maxIdentifierLength+1), "two\nlines", "a b", "E\x00", "é"} {
		for _, body := range []map[string]string{{"aid": bad}, {"aid": good, "controller_aid": bad}} {
			b, _ := json.Marshal(body)
			wantStatus(t, send(w.router, "/enroll", b, true), 400, fmt.Sprintf("enrolling %.20q", body))
		}
		b, _ := json.Marshal(map[string]string{"aid": bad, "event_b64": "e30", "cesr_signature": "x"})
		wantStatus(t, send(w.router, "/witness/event", b, true), 400, "an event under no identifier")
	}
	if n := rowsIn(t, dir, "enrollments"); n != 0 {
		t.Fatalf("%d were enrolled", n)
	}
	for _, ok := range []string{good, "1AAA" + strings.Repeat("a", 44), strings.Repeat("E", maxIdentifierLength)} {
		b, _ := json.Marshal(map[string]string{"aid": ok, "controller_aid": ok})
		wantStatus(t, send(w.router, "/enroll", b, true), 200, "enrolling an identifier")
	}
}

// What is held under a name that is no identifier, or in an event over the
// bound, is loaded and served as before.
func TestWhatIsHeldIsServedAsBefore(t *testing.T) {
	dir := t.TempDir()
	w := startWitness(t, dir)
	odd := "did:web:" + strings.Repeat("x", 2*maxIdentifierLength)
	reads := []string{"/witness/kel/%s", "/witness/kel/%s/tip?nonce=n", "/witness/kel/%s/event/0", "/public/kel-digest?seq=0&aid=%s"}
	for _, r := range reads {
		if code := getJSON(t, w.router, fmt.Sprintf(r, odd), new(interface{})); code != 400 {
			t.Errorf("%.30s of nothing held under no identifier is answered %d", r, code)
		}
	}
	if code := getJSON(t, w.router, "/witness/ksn/did:web:x", new(interface{})); code != 400 {
		t.Errorf("the key state of no identifier is answered %d", code)
	}
	wantStatus(t, send(w.router, "/public/kel-check", []byte(`{"aid":"a b"}`), true), 400, "a cross-check of no identifier")

	large, _ := keri.BuildInteraction(keri.InteractionInput{Prefix: odd, PriorSAID: strings.Repeat("E", 44), SN: 0, Data: seals(15000)})
	if len(large) <= maxEventBody {
		t.Fatalf("the event held is only %d bytes", len(large))
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "db", "witness-watcher.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kel_events (aid, sequence_num, event_json, event_digest, received_at, raw_b64, cesr_signature) VALUES (?,0,?,'E','2026-01-01T00:00:00Z',?,'AA')`,
		odd, string(large), base64.StdEncoding.EncodeToString(large)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	w.restart()
	for _, r := range reads {
		if code := getJSON(t, w.router, fmt.Sprintf(r, odd), new(interface{})); code != 200 {
			t.Errorf("%.30s of what is held is answered %d", r, code)
		}
	}
	if got := getLog(t, w.router, odd); len(got.KEL) != 1 {
		t.Errorf("%d events are served", len(got.KEL))
	}
}

// everythingLogged runs do and returns what was logged meanwhile, by this
// service and by the request log.
func everythingLogged(t *testing.T, w *aKeptWitness, do func(router http.Handler)) string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stdout := os.Stdout
	os.Stdout = f
	log.SetOutput(f)
	defer func() { os.Stdout = stdout; log.SetOutput(os.Stderr) }()
	do(w.srv.Router())
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Neither an answer nor a log line repeats a long text a sender wrote.
func TestAnswersAndLogLinesStayShort(t *testing.T) {
	w := startWitness(t, t.TempDir())
	long := strings.Repeat("Z", 10<<10)
	aid := strings.Repeat("E", 44)
	of := func(event string) []byte {
		return eventBody(aid, []byte(event), []string{"junk"})
	}
	post := func(path string, body []byte) *http.Request {
		return httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	}
	// The answer to an enrolment names the host it was asked at.
	longHost, longID := post("/enroll", []byte(fmt.Sprintf(`{"aid":%q}`, aid))), httptest.NewRequest(http.MethodGet, "/health", nil)
	longHost.Host = long
	longID.Header.Set("X-Request-Id", long)
	requests := map[string]*http.Request{
		"a long place":      post("/witness/event", of(fmt.Sprintf(`{"t":"ixn","i":%q,"s":%q}`, aid, long))),
		"a long number":     post("/witness/event", of(fmt.Sprintf(`{"t":"ixn","i":%q,"s":%s}`, aid, strings.Repeat("9", 10<<10)))),
		"a long threshold":  post("/witness/event", of(fmt.Sprintf(`{"t":"icp","i":%q,"s":"0","kt":%q}`, aid, long))),
		"a long signature":  post("/witness/event", eventBody(aid, []byte(fmt.Sprintf(`{"t":"ixn","i":%q,"s":"0"}`, aid)), []string{long})),
		"a long aid":        post("/enroll", []byte(fmt.Sprintf(`{"aid":%q}`, long))),
		"a long path":       httptest.NewRequest(http.MethodGet, "/witness/kel/"+long, nil),
		"a long query":      httptest.NewRequest(http.MethodGet, "/public/kel-digest?seq=0&aid="+long, nil),
		"a long nonce":      httptest.NewRequest(http.MethodGet, "/witness/kel/"+aid+"/tip?nonce="+long, nil),
		"a long host":       longHost,
		"a long request id": longID,
		"a long method":     httptest.NewRequest(long, "/health", nil),
	}
	for what, req := range requests {
		rec := httptest.NewRecorder()
		logged := everythingLogged(t, w, func(router http.Handler) { router.ServeHTTP(rec, req) })
		if rec.Body.Len() > 2*maxSaid {
			t.Errorf("%s is answered with %d bytes", what, rec.Body.Len())
		}
		if len(logged) == 0 || len(logged) > 1500 {
			t.Errorf("%s is logged in %d bytes", what, len(logged))
		}
	}

	enrolled := "E" + strings.Repeat("abc", 14) + "d"
	logged := everythingLogged(t, w, func(router http.Handler) {
		wantStatus(t, send(router, "/enroll", []byte(fmt.Sprintf(`{"aid":%q}`, enrolled)), true), 200, "an enrolment")
	})
	if strings.Contains(logged, enrolled) || !strings.Contains(logged, enrolled[:12]) {
		t.Errorf("the log names the identifier whole, or not at all: %s", logged)
	}
}

// A sender's request id stays inside the field the line keeps for it.
func TestARequestIDIsOneFieldOfTheLogLine(t *testing.T) {
	w := startWitness(t, t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("X-Request-Id", `host/a-1.b_2] "GET x`)
	logged := everythingLogged(t, w, func(router http.Handler) { router.ServeHTTP(httptest.NewRecorder(), req) })
	if !strings.Contains(logged, "[host/a-1.b_2GETx]") {
		t.Errorf("logged as %s", logged)
	}
}

func TestAnErrorIsCutBetweenCharacters(t *testing.T) {
	if got := cut("aé", 2); got != "a…" {
		t.Errorf("got %q", got)
	}
	if got := cut("short", 5); got != "short" {
		t.Errorf("got %q", got)
	}
}

// An IPv6 sender is counted by its /64, an IPv4 one by its address.
func TestTheRateLimitCountsASenderOnce(t *testing.T) {
	l := newIPLimiter(2, time.Hour)
	if !l.allow("2001:db8::1") || !l.allow("2001:db8::2") || l.allow("2001:db8::3") {
		t.Error("addresses of one /64 are not counted together")
	}
	for _, other := range []string{"2001:db8:0:1::1", "192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if !l.allow(other) {
			t.Errorf("%s is counted with another sender", other)
		}
	}
}

// The addresses the rate limit remembers are those of the last window.
func TestTheRateLimitForgetsAnAddressThatStopped(t *testing.T) {
	l := newIPLimiter(2, 50*time.Millisecond)
	for i := 0; i < 1000; i++ {
		l.allow(fmt.Sprint(i))
	}
	time.Sleep(120 * time.Millisecond)
	if !l.allow("another") || !l.allow("another") || l.allow("another") {
		t.Error("the limit is not two in a window")
	}
	if len(l.hits) != 1 {
		t.Errorf("%d addresses are remembered", len(l.hits))
	}
}

func TestAForwardedAddressIsNoLongerThanAnAddress(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "192.0.2.1")
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("X-Forwarded-For", strings.Repeat("x", 9000))
	if got := clientIP(req); got != "192.0.2.1" {
		t.Errorf("counted as %.80q", got)
	}
}
