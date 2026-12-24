package api

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"
)

// faster is how much shorter than in service the times are in these tests.
const faster = 20

// listening runs the service's server on a free port of this machine, with its
// times made shorter, and tells when each request has been handled.
func listening(t *testing.T, router http.Handler) (srv *http.Server, addr string, handled chan struct{}) {
	t.Helper()
	handled = make(chan struct{}, 100)
	srv = HTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router.ServeHTTP(w, r)
		handled <- struct{}{}
	}))
	for _, d := range []*time.Duration{&srv.ReadHeaderTimeout, &srv.ReadTimeout, &srv.WriteTimeout, &srv.IdleTimeout} {
		if *d <= 0 {
			t.Fatal("a time has no bound")
		}
		*d /= faster
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(smallBuffers{ln})
	t.Cleanup(func() { srv.Close() })
	return srv, ln.Addr().String(), handled
}

// smallBuffers keeps little of an answer in the system for a client that does
// not read it. How much a system keeps by itself differs.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		err = c.(*net.TCPConn).SetWriteBuffer(4 << 10)
	}
	return c, err
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// closedWithin requires the server to end the connection in about the time
// given, and returns what it said first.
func closedWithin(t *testing.T, c net.Conn, want time.Duration, what string) string {
	t.Helper()
	began := time.Now()
	c.SetReadDeadline(began.Add(want + 5*time.Second))
	said, err := io.ReadAll(c)
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatalf("%s was still connected after %v", what, time.Since(began))
	}
	if took := time.Since(began); took < want/2 {
		t.Fatalf("%s was cut off after %v, long before %v", what, took, want)
	}
	return string(said)
}

func TestTheTimesFitOneAnother(t *testing.T) {
	s := HTTPServer("127.0.0.1:0", nil)
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout < s.ReadHeaderTimeout || s.WriteTimeout <= s.ReadTimeout {
		t.Errorf("the times are %v, %v and %v", s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout)
	}
	// An Identity Agent waits 10 seconds for one answer, and 30 for all it tries.
	const longestWait = 30 * time.Second
	if s.ReadTimeout < longestWait || s.WriteTimeout-s.ReadTimeout < longestWait {
		t.Errorf("a caller may wait %v, and has %v to send and %v to be answered", longestWait, s.ReadTimeout, s.WriteTimeout-s.ReadTimeout)
	}
	if s.IdleTimeout <= time.Minute {
		t.Errorf("an unused connection is closed after %v, before a proxy closes it", s.IdleTimeout)
	}
	if s.MaxHeaderBytes <= 2*maxInceptionHeader || s.MaxHeaderBytes >= http.DefaultMaxHeaderBytes {
		t.Errorf("the headers may be %d bytes", s.MaxHeaderBytes)
	}
}

func TestASenderThatNeverFinishesIsCutOff(t *testing.T) {
	dir := t.TempDir()
	w := startWitness(t, dir)
	srv, addr, _ := listening(t, w.router)

	t.Run("its headers", func(t *testing.T) {
		t.Parallel()
		c := dial(t, addr)
		io.WriteString(c, "POST /enroll HTTP/1.1\r\nHost: w\r\n")
		closedWithin(t, c, srv.ReadHeaderTimeout, "a sender that never ends its headers")
	})
	t.Run("its body", func(t *testing.T) {
		t.Parallel()
		c := dial(t, addr)
		body := fmt.Sprintf(`{"aid":%q}`, strings.Repeat("E", 44))
		// The JSON is whole; the body is not.
		fmt.Fprintf(c, "POST /enroll HTTP/1.1\r\nHost: w\r\nContent-Length: %d\r\n\r\n%s", len(body)+10, body)
		said := closedWithin(t, c, srv.ReadTimeout, "a sender that never ends its body")
		// Never 400, which an Identity Agent takes as a judgement.
		if !strings.HasPrefix(said, "HTTP/1.1 408 ") {
			t.Errorf("it was answered %.100q", said)
		}
		if n := rowsIn(t, dir, "enrollments"); n != 0 {
			t.Errorf("%d were enrolled", n)
		}
	})
	t.Run("a next request", func(t *testing.T) {
		t.Parallel()
		c := dial(t, addr)
		io.WriteString(c, "GET /health HTTP/1.1\r\nHost: w\r\n\r\n")
		closedWithin(t, c, srv.IdleTimeout, "a connection with no next request")
	})
}

// A large event of an Identity Agent, sent over most of the time there is,
// is taken.
func TestAnHonestSlowSenderIsNotCutOff(t *testing.T) {
	w := startWitness(t, t.TempDir())
	srv, addr, _ := listening(t, w.router)
	_, bodies := largestHonestEvents(t, false)
	c := dial(t, addr)
	fmt.Fprintf(c, "POST /witness/event HTTP/1.1\r\nHost: w\r\nContent-Length: %d\r\n\r\n", len(bodies[0]))
	const pieces = 20
	for rest := bodies[0]; len(rest) > 0; {
		n := min(len(rest), len(bodies[0])/pieces+1)
		time.Sleep(srv.ReadTimeout * 6 / 10 / pieces)
		if _, err := c.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("answered %d", resp.StatusCode)
	}
}

// A client that asks for a large log and does not read it is let go.
func TestAClientThatDoesNotReadIsLetGo(t *testing.T) {
	w := startWitness(t, t.TempDir())
	a, b := newKeyPair(t), newKeyPair(t)
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: pubs(a), NextDigests: digs(b), Data: seals(6500), Derivation: "self-addressing"})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	wantStatus(t, postEvent(t, w.router, ev.Identifier, raw, a.priv), 200, "a large event")
	srv, addr, handled := listening(t, w.router)
	c := dial(t, addr)
	if err := c.(*net.TCPConn).SetReadBuffer(4 << 10); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "GET /witness/kel/%s HTTP/1.1\r\nHost: w\r\n\r\n", ev.Identifier)
	select {
	case <-handled:
		t.Fatal("the answer fitted the buffers, so nothing was tested")
	case <-time.After(srv.WriteTimeout / 4):
	}
	select {
	case <-handled:
	case <-time.After(srv.WriteTimeout + 5*time.Second):
		t.Fatal("the request is still held")
	}
}

func TestHeadersAreBounded(t *testing.T) {
	w := startWitness(t, t.TempDir())
	_, addr, _ := listening(t, w.router)
	ask := func(size int) int {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/witness/ksn/"+strings.Repeat("E", 44), nil)
		req.Header.Set(headerInception, string(bytes.Repeat([]byte("A"), size)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := ask(maxInceptionHeader); code != 200 {
		t.Errorf("the largest inception is answered %d", code)
	}
	if code := ask(2 * maxHeaderBytes); code != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("headers over the bound are answered %d", code)
	}
}
