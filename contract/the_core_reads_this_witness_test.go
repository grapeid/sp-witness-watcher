// Package contract runs the Identity Agent core's own witness client against
// this service's real router, so the two cannot drift apart unnoticed: what
// the core asks is what this witness answers, verified the way the core
// verifies it, with nothing faked on either side.
package contract

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/witness"

	keri "github.com/grapeid/keri-go"
	"github.com/grapeid/sp-common/sign"

	"github.com/grapeid/sp-witness-watcher/internal/api"
	"github.com/grapeid/sp-witness-watcher/internal/store"
)

// aWitness is this service, served over HTTP, and its witness key.
func aWitness(t *testing.T) (url, key string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := sign.LoadOrCreateIdentity(filepath.Join(dir, "service_identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(api.New(st, id).Router())
	t.Cleanup(ts.Close)
	return ts.URL, id.AID
}

// keyPair is a controller key and its qb64 public form and next-key digest.
type keyPair struct {
	priv     ed25519.PrivateKey
	pub, dig string
}

func newKeyPair(t *testing.T) keyPair {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	q, err := keri.MatterQB64("D", pub)
	if err != nil {
		t.Fatal(err)
	}
	d, err := keri.NextDigest(q)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{priv: priv, pub: q, dig: d}
}

// identity is a controller's key log built by keri-go, as an Identity Agent
// publishes it, and the records an Identity Agent presents for it.
type identity struct {
	aid     string
	witness string
	current keyPair
	next    keyPair
	raw     [][]byte
	said    []string
	records []map[string]interface{}
}

func one() *int { n := 1; return &n }

// founded is an identity that designates the witness whose key is wit, with a
// threshold of one.
func founded(t *testing.T, wit string) *identity {
	t.Helper()
	cur, next := newKeyPair(t), newKeyPair(t)
	raw, err := keri.BuildInception(keri.InceptionInput{
		Keys: []string{cur.pub}, NextDigests: []string{next.dig},
		Witnesses: []string{wit}, Toad: one(), Derivation: "self-addressing",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	id := &identity{aid: ev.Identifier, witness: wit, current: cur, next: next}
	id.add(t, raw, ev.SAID)
	return id
}

func (id *identity) add(t *testing.T, raw []byte, said string) {
	t.Helper()
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(id.current.priv, raw), keri.SignaturePlace{Index: 0, Ondex: 0})
	if err != nil {
		t.Fatal(err)
	}
	id.raw, id.said = append(id.raw, raw), append(id.said, said)
	id.records = append(id.records, map[string]interface{}{
		"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signature": sig,
	})
}

func (id *identity) interact(t *testing.T) {
	t.Helper()
	sn := len(id.raw)
	seal := json.RawMessage(fmt.Sprintf(`{"d":"%s"}`, id.said[sn-1]))
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: id.aid, PriorSAID: id.said[sn-1], SN: sn, Data: []json.RawMessage{seal}})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	id.add(t, raw, ev.SAID)
}

// rotate moves the identity to the key it committed to, keeping its witness.
func (id *identity) rotate(t *testing.T) {
	t.Helper()
	sn := len(id.raw)
	after := newKeyPair(t)
	raw, err := keri.BuildRotation(keri.RotationInput{
		Prefix: id.aid, PriorSAID: id.said[sn-1], SN: sn,
		Keys: []string{id.next.pub}, NextDigests: []string{after.dig},
		PriorWitnesses: []string{id.witness}, Toad: one(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	id.current, id.next = id.next, after
	id.add(t, raw, ev.SAID)
}

// publish sends events from..len-1 to the witness, as an Identity Agent does,
// and keeps each receipt on its record.
func (id *identity) publish(t *testing.T, url string, from int) {
	t.Helper()
	for i := from; i < len(id.raw); i++ {
		body, _ := json.Marshal(map[string]interface{}{
			"aid": id.aid, "event_b64": base64.StdEncoding.EncodeToString(id.raw[i]),
			"cesr_signature": id.records[i]["cesr_signature"],
		})
		resp, err := http.Post(url+"/witness/event", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			WitnessAID    string `json:"witness_aid"`
			CesrSignature string `json:"cesr_signature"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil {
			t.Fatalf("event %d was not receipted: %d %v", i, resp.StatusCode, err)
		}
		id.records[i]["witness_receipts"] = []interface{}{
			map[string]interface{}{"witness": out.WitnessAID, "cesr_signature": out.CesrSignature},
		}
	}
}

func pool(url, key string) []witness.BootstrapWitness {
	return []witness.BootstrapWitness{{AID: key, WitnessKey: key, URL: url}}
}

// readCopy is the core's ReadWitnessCopies, as a restore calls it, for one
// witness.
func readCopy(t *testing.T, url, key, aid string, presented []map[string]interface{}) witness.WitnessCopy {
	t.Helper()
	copies := witness.ReadWitnessCopies(nil, pool(url, key), aid, presented, []string{key})
	if len(copies) != 1 {
		t.Fatalf("%d copies for one witness", len(copies))
	}
	return copies[0]
}

func TestARestoreReadsAnInceptionOnlyLog(t *testing.T) {
	url, key := aWitness(t)
	id := founded(t, key)
	id.publish(t, url, 0)

	c := readCopy(t, url, key, id.aid, id.records)
	if c.Err != "" {
		t.Fatalf("the witness gave no answer: %s", c.Err)
	}
	if c.State.SN != 0 || c.State.SAID != id.said[0] || len(c.Log) != 1 {
		t.Fatalf("stated %d %q with %d events, want 0 %q with 1", c.State.SN, c.State.SAID, len(c.Log), id.said[0])
	}
	if _, why := witness.VerifySignedLog(id.aid, c.Log); why != "" {
		t.Fatalf("the copy served is not a signed key log: %s", why)
	}

	got := witness.Corroborate(nil, pool(url, key), id.aid, id.records)
	if !got.Corroborated() || got.Asked != 1 || got.Held != 1 {
		t.Fatalf("an inception-only log was not corroborated: %+v", got)
	}
}

func TestARestoreTakesTheLongerLogTheWitnessHolds(t *testing.T) {
	url, key := aWitness(t)
	id := founded(t, key)
	id.interact(t)
	id.rotate(t)
	id.interact(t)
	id.publish(t, url, 0)

	// The restoring device holds only the inception; the witness holds four
	// events, a rotation among them, and says so.
	c := readCopy(t, url, key, id.aid, id.records[:1])
	if c.Err != "" {
		t.Fatalf("the witness gave no answer: %s", c.Err)
	}
	if c.State.SN != 3 || c.State.SAID != id.said[3] || len(c.Log) != 4 {
		t.Fatalf("stated %d %q with %d events, want 3 %q with 4", c.State.SN, c.State.SAID, len(c.Log), id.said[3])
	}
	if _, why := witness.VerifySignedLog(id.aid, c.Log); why != "" {
		t.Fatalf("the copy served is not a signed key log: %s", why)
	}

	got := witness.Corroborate(nil, pool(url, key), id.aid, id.records)
	if !got.Corroborated() || got.Held != 1 {
		t.Fatalf("the whole log was not corroborated: %+v", got)
	}
	// A claim presenting the log without its rotation is the withheld rotation
	// the notice exists to catch.
	short := witness.Corroborate(nil, pool(url, key), id.aid, id.records[:2])
	if !short.Contradicted || short.Corroborated() {
		t.Fatalf("a log with its rotation withheld was not contradicted: %+v", short)
	}
}

func TestAWitnessHoldingNothingSaysSoAndCorroboratesNothing(t *testing.T) {
	url, key := aWitness(t)
	id := founded(t, key)

	c := readCopy(t, url, key, id.aid, id.records)
	if c.Err != "" || c.State.SN != -1 || c.State.SAID != "" {
		t.Fatalf("a witness holding nothing: err %q, stated %d %q", c.Err, c.State.SN, c.State.SAID)
	}
	got := witness.Corroborate(nil, pool(url, key), id.aid, id.records)
	if got.Corroborated() || got.Asked != 1 || got.Empty != 1 {
		t.Fatalf("a witness holding nothing corroborated: %+v", got)
	}
}

func TestAReaderWithTheWrongInceptionIsToldNothingIsHeld(t *testing.T) {
	url, key := aWitness(t)
	id := founded(t, key)
	id.interact(t)
	id.publish(t, url, 0)
	stranger := founded(t, key)

	c := readCopy(t, url, key, id.aid, stranger.records)
	if c.Err != "" || c.State.SN != -1 {
		t.Fatalf("a reader presenting another identity's inception: err %q, stated %d", c.Err, c.State.SN)
	}
	c = readCopy(t, url, key, id.aid, nil)
	if c.Err != "" || c.State.SN != -1 {
		t.Fatalf("a reader presenting nothing: err %q, stated %d", c.Err, c.State.SN)
	}
}

func TestTheNoticeIsBelievedOnlyUnderTheWitnessesKey(t *testing.T) {
	url, key := aWitness(t)
	_, otherKey := aWitness(t)
	id := founded(t, key)
	id.publish(t, url, 0)
	ctx := context.Background()

	ks, err := witness.FetchKeyState(ctx, http.DefaultClient, url, key, id.aid, id.records, time.Now())
	if err != nil || ks.SN != 0 {
		t.Fatalf("under the witness's own key: %+v %v", ks, err)
	}
	if _, err := witness.FetchKeyState(ctx, http.DefaultClient, url, otherKey, id.aid, id.records, time.Now()); err == nil {
		t.Fatal("the notice was believed under a key that is not the witness's")
	}
	if _, err := witness.FetchKeyState(ctx, http.DefaultClient, url, key, id.aid, id.records, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("the notice was believed an hour after it was given")
	}
}

func TestTheWitnessIsFoundAtTheLocationItSigns(t *testing.T) {
	// One witness, answering at two addresses: the registry's, and the one its
	// operator configured.
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := sign.LoadOrCreateIdentity(filepath.Join(dir, "service_identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	router := api.New(st, id).Router()
	registered, configured := httptest.NewServer(router), httptest.NewServer(router)
	defer registered.Close()
	defer configured.Close()

	// With no address configured the witness gives none, and is asked at the
	// registry's address.
	t.Setenv("WW_WITNESS_PUBLIC_URL", "")
	if got := witness.LocateWitness(context.Background(), http.DefaultClient, registered.URL, id.AID); got != registered.URL {
		t.Fatalf("with no location given, located at %q, not the registry's %q", got, registered.URL)
	}
	// With one configured, it is found there, and a restore reads it there.
	t.Setenv("WW_WITNESS_PUBLIC_URL", configured.URL+"/")
	if got := witness.LocateWitness(context.Background(), http.DefaultClient, registered.URL, id.AID); got != configured.URL {
		t.Fatalf("located at %q, not the signed %q", got, configured.URL)
	}
	who := founded(t, id.AID)
	who.publish(t, registered.URL, 0)
	if c := readCopy(t, registered.URL, id.AID, who.aid, who.records); c.Err != "" || c.URL != configured.URL || c.State.SN != 0 {
		t.Fatalf("read at %q (err %q, stated %d), not at the signed location %q", c.URL, c.Err, c.State.SN, configured.URL)
	}
}
