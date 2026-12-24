package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5/middleware"
)

// How much one request may be, and how long it may take. The bounds stand here
// and are applied to every route at once (Router, HTTPServer), so a route added
// later has them without asking.

const (
	// maxBody is the largest request body of any route not named in bodyLimits.
	// The largest an Identity Agent sends there, a cross-check it signs, is under
	// 400 bytes.
	maxBody = 16 << 10

	// maxEventBody is the largest body that carries a key event: its bytes in
	// base64 and a signature per signer. An Identity Agent acting as a witness
	// takes 256 KiB, and an event does not grow with the age of its identity,
	// only with its keys, its witnesses and what it seals.
	maxEventBody = 1 << 20

	// maxHeaderBytes bounds the request line and the headers together. The
	// largest an Identity Agent sends is an inception event of up to
	// maxInceptionHeader beside a few short ones.
	maxHeaderBytes = 32 << 10

	// maxHostLength is the longest DNS name with a port. The host a request names
	// is repeated in the addresses /enroll answers with.
	maxHostLength = 253 + len(":65535")

	// maxSaid bounds what an error says, in an answer or a log line. An error may
	// quote what was sent.
	maxSaid = 512

	// maxLoggedURI bounds the request target in a log line. The longest an
	// Identity Agent asks for, a tip with its nonce, is under 200.
	maxLoggedURI = 256
)

// bodyLimits are the routes whose body may be larger than maxBody.
var bodyLimits = map[string]int64{
	"/witness/event":     maxEventBody,
	"/api/witness/event": maxEventBody,
}

func bodyLimit(path string) int64 {
	if n, ok := bodyLimits[path]; ok {
		return n
	}
	return maxBody
}

// The times one connection may take. An Identity Agent waits at most 10 seconds
// for the answer to an event, 8 to a read and 30 for everything it tries at once,
// so none of these is shorter than an honest caller waits. The time a sleeping
// machine takes to wake is not counted: the proxy in front holds the request
// until this server listens.
const (
	readHeaderTimeout = 10 * time.Second

	// readTimeout is for the whole request. An event of 16 owners, 20 new
	// witnesses and 100 seals, 22 KB, arrives in it at 6 kbit/s.
	readTimeout = 30 * time.Second

	// writeTimeout runs from the end of the headers, so it holds the time the
	// body takes to arrive, and a minute more to judge the request and for the
	// caller to read the answer.
	writeTimeout = readTimeout + time.Minute

	// idleTimeout is longer than a proxy keeps an unused connection (commonly 60
	// seconds), so it is the proxy that closes it, and never this server just as
	// a request is sent on it.
	idleTimeout = 2 * time.Minute
)

// HTTPServer is the server this service runs on, with a bound on every time and
// on the headers.
func HTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// boundEveryRequest is the one place a request's body is bounded. A body that
// states a larger size is refused unread; one that states none is cut off at the
// bound by the reader the handler is given, which readJSON answers.
func boundEveryRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Host) > maxHostLength {
			writeErr(w, http.StatusBadRequest, "the host is not a name")
			return
		}
		limit := bodyLimit(r.URL.Path)
		if r.ContentLength > limit {
			writeErr(w, http.StatusRequestEntityTooLarge, tooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

const tooLarge = "the request body is larger than this service reads"

// readJSON reads the whole body into v, or answers why not and returns false.
//
// A body that did not arrive is answered 408 and never 400: an Identity Agent
// takes a 400 as this witness's judgement of the event, and nothing was judged.
func readJSON(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	body, err := io.ReadAll(r.Body)
	if over := (*http.MaxBytesError)(nil); errors.As(err, &over) {
		writeErr(w, http.StatusRequestEntityTooLarge, tooLarge)
		return false
	}
	if err != nil {
		writeErr(w, http.StatusRequestTimeout, "the request body did not arrive whole; send it again")
		return false
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return false
	}
	return true
}

// cut is text, or its beginning when it is longer than max bytes.
func cut(text string, max int) string {
	if len(text) <= max {
		return text
	}
	for max > 0 && !utf8.RuneStart(text[max]) {
		max--
	}
	return text[:max] + "…"
}

// maxIdentifierLength bounds an identifier. A KERI identifier is 44 characters,
// or 48 for some key codes.
const maxIdentifierLength = 256

// isIdentifier is whether text has the form of a KERI identifier: characters of
// base64url, and not more of them than any identifier has. Whether it is one is
// for the event that establishes it to show.
func isIdentifier(text string) bool {
	if text == "" || len(text) > maxIdentifierLength {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// mayAskAbout is whether a read about aid is answered: it has the form of an
// identifier, or something is held under it, which is served whatever its form.
// Otherwise the answer is given here.
func (s *Server) mayAskAbout(w http.ResponseWriter, aid string) bool {
	if isIdentifier(aid) {
		return true
	}
	held, err := s.Store.Holds(aid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !held {
		writeErr(w, http.StatusBadRequest, "not an identifier")
	}
	return held
}

// logRequests is chi's request log with a bound on what a request says of itself.
func logRequests(next http.Handler) http.Handler {
	return middleware.RequestLogger(shortLog{&middleware.DefaultLogFormatter{
		Logger: log.New(os.Stdout, "", log.LstdFlags), NoColor: runtime.GOOS == "windows",
	}})(next)
}

type shortLog struct{ middleware.LogFormatter }

// plain leaves of a sender's own request id what such an id is written with, so
// that it stays one field of the line.
func plain(id string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._/-", c) {
			return c
		}
		return -1
	}, id)
}

func (f shortLog) NewLogEntry(r *http.Request) middleware.LogEntry {
	ctx := r.Context()
	if id := middleware.GetReqID(ctx); id != "" {
		ctx = context.WithValue(ctx, middleware.RequestIDKey, cut(plain(id), 64))
	}
	// A copy: the handlers see the request as it came.
	said := r.WithContext(ctx)
	said.Method = cut(r.Method, 16)
	said.Host = cut(r.Host, maxHostLength)
	said.RequestURI = cut(r.RequestURI, maxLoggedURI)
	return f.LogFormatter.NewLogEntry(said)
}
