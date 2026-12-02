package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A caller cannot choose the address it is counted as by writing a header.
//
// Fails when the router believes True-Client-IP, X-Real-IP or X-Forwarded-For
// from a caller that is not a trusted proxy (chi's RealIP middleware did).
func TestAForwardingHeaderFromAStrangerIsNotBelieved(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	for _, h := range []string{"True-Client-IP", "X-Real-IP", "X-Forwarded-For"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "203.0.113.9:4000"
		r.Header.Set(h, "198.51.100.7")
		if got := clientIP(r); got != "203.0.113.9" {
			t.Fatalf("%s moved the caller to %s", h, got)
		}
	}
}

func TestAForwardingHeaderIsBelievedOnlyFromATrustedProxy(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.2.3:4000"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.7, 10.9.9.9")
	if got := clientIP(r); got != "198.51.100.7" {
		t.Fatalf("through a trusted proxy the caller is %s, want the nearest address that is not a proxy", got)
	}
	r.RemoteAddr = "203.0.113.9:4000"
	if got := clientIP(r); got != "203.0.113.9" {
		t.Fatalf("a stranger writing X-Forwarded-For was believed: %s", got)
	}
}

// The whole router counts the connection, not the header, and the cross-check
// is limited like every other public route.
//
// Fails when a header can name a fresh caller for each request, or when
// /public/kel-check has no limit.
func TestAHeaderCannotGetPastTheLimitOnTheCrossCheck(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	router, _ := hexWorld(t)
	limited := false
	for i := 0; i < 200 && !limited; i++ {
		req := httptest.NewRequest(http.MethodPost, "/public/kel-check", strings.NewReader(`{"aid":"EAlice","seq":0,"digest":"Ex"}`))
		req.RemoteAddr = "203.0.113.9:4000"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i%250))
		req.Header.Set("X-Real-IP", fmt.Sprintf("192.0.2.%d", i%250))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		limited = rec.Code == http.StatusTooManyRequests
	}
	if !limited {
		t.Fatal("200 cross-checks from one connection were never limited")
	}
}

// Health tells a caller whom it was counted as, so an operator behind a proxy
// can see whether callers are counted apart.
//
// Fails when health names the connection where a trusted proxy forwarded the
// caller, or believes the header from a stranger.
func TestHealthSaysWhomTheCallerWasCountedAs(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8")
	router, _ := hexWorld(t)
	ask := func(from, forwarded string) string {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.RemoteAddr = from
		req.Header.Set("X-Forwarded-For", forwarded)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var body struct {
			Caller string `json:"caller"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("health did not answer JSON: %v", err)
		}
		return body.Caller
	}
	if got := ask("10.1.2.3:4000", "198.51.100.7"); got != "198.51.100.7" {
		t.Errorf("through a trusted proxy the caller is reported as %q, want the forwarded address", got)
	}
	if got := ask("203.0.113.9:4000", "198.51.100.7"); got != "203.0.113.9" {
		t.Errorf("a stranger's forwarding header was believed: %q", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("health names its caller and may be cached: Cache-Control %q", got)
	}
}

// A proxy's own header names the caller, and only that proxy is believed.
//
// Fails when the header is believed from a stranger, when something that is
// not an address is taken from it, or when it is not preferred to
// X-Forwarded-For on a trusted connection.
func TestAProxysOwnHeaderNamesTheCallerOnlyFromATrustedProxy(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8")
	t.Setenv("CLIENT_ADDRESS_HEADER", "Fly-Client-IP")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.2.3:4000"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.7")
	r.Header.Set("Fly-Client-IP", "203.0.113.50")
	if got := clientIP(r); got != "203.0.113.50" {
		t.Fatalf("through a trusted proxy the caller is %s, want the address the proxy stated", got)
	}
	r.Header.Set("Fly-Client-IP", "not an address")
	if got := clientIP(r); got != "10.1.2.3" {
		t.Fatalf("a header that holds no address: the caller is %s, want the connection", got)
	}
	r.Header.Del("Fly-Client-IP")
	if got := clientIP(r); got != "10.1.2.3" {
		t.Fatalf("a configured header that is missing: the caller is %s, want the connection, not X-Forwarded-For", got)
	}
	// A caller's own copy ahead of the proxy's is not believed.
	r.Header.Add("Fly-Client-IP", "6.6.6.6")
	r.Header.Add("Fly-Client-IP", "203.0.113.50")
	if got := clientIP(r); got != "10.1.2.3" {
		t.Fatalf("a header sent twice: the caller is %s, want the connection", got)
	}
	// One address written two ways is one caller.
	for _, form := range []string{"::ffff:203.0.113.50", "203.0.113.50"} {
		r.Header.Set("Fly-Client-IP", form)
		if got := clientIP(r); got != "203.0.113.50" {
			t.Fatalf("%s is counted as %s, want 203.0.113.50", form, got)
		}
	}
	for _, form := range []string{"2001:DB8::1", "2001:db8:0::1"} {
		r.Header.Set("Fly-Client-IP", form)
		if got := clientIP(r); got != "2001:db8::1" {
			t.Fatalf("%s is counted as %s, want 2001:db8::1", form, got)
		}
	}
	// A forwarding header a proxy appends to cannot be named as the header.
	for _, name := range []string{"X-Forwarded-For", "x-forwarded-for", "Forwarded"} {
		t.Setenv("CLIENT_ADDRESS_HEADER", name)
		r.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.7")
		if got := clientIP(r); got != "198.51.100.7" {
			t.Fatalf("with %s named as the header the caller is %s, want it read as a forwarding header", name, got)
		}
	}
	t.Setenv("CLIENT_ADDRESS_HEADER", "Fly-Client-IP")
	r.Header.Set("Fly-Client-IP", "203.0.113.50")
	r.RemoteAddr = "192.0.2.9:4000"
	if got := clientIP(r); got != "192.0.2.9" {
		t.Fatalf("a stranger writing the proxy's header was believed: %s", got)
	}
	t.Setenv("CLIENT_ADDRESS_HEADER", "")
	r.RemoteAddr = "10.1.2.3:4000"
	if got := clientIP(r); got != "198.51.100.7" {
		t.Fatalf("with no header configured the caller is %s, want the one X-Forwarded-For names", got)
	}
	r.Header.Set("X-Forwarded-For", "6.6.6.6, ::ffff:198.51.100.7")
	if got := clientIP(r); got != "198.51.100.7" {
		t.Fatalf("an address X-Forwarded-For writes as IPv6 is counted as %s, want 198.51.100.7", got)
	}
}
