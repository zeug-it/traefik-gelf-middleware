package traefik_gelf_middleware

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// serve runs one request through a middleware built from config and returns the response and
// the messages, rendered from the emitted records as the sender goroutine does.
func serve(t *testing.T, config *Config, next http.HandlerFunc, req *http.Request) (*httptest.ResponseRecorder, [][]byte) {
	t.Helper()
	m, out := collect(t, config, next)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	return rec, *out
}

// collect builds a middleware whose records are rendered into out instead of sent.
func collect(t *testing.T, config *Config, next http.HandlerFunc) (*Middleware, *[][]byte) {
	t.Helper()
	h, err := New(context.Background(), next, config, "gelf")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out := &[][]byte{}
	h.(*Middleware).emit = func(r *record) {
		if b := render(r); b != nil {
			*out = append(*out, b)
		}
	}
	return h.(*Middleware), out
}

// servePanicking runs req through m and returns what the caller of m recovers.
func servePanicking(m http.Handler, req *http.Request) (p interface{}) {
	defer func() { p = recover() }()
	m.ServeHTTP(httptest.NewRecorder(), req)
	return nil
}

// abortedRequest is a request whose client has gone away.
func abortedRequest() *http.Request {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return httptest.NewRequest(http.MethodGet, "/stream", nil).WithContext(ctx)
}

// testConfig is the default configuration with the required address.
func testConfig() *Config {
	c := CreateConfig()
	c.Address = "127.0.0.1:12201"
	return c
}

func decode(t *testing.T, out [][]byte) map[string]interface{} {
	t.Helper()
	if len(out) != 1 {
		t.Fatalf("%d messages, want 1", len(out))
	}
	var g map[string]interface{}
	if err := json.Unmarshal(out[0], &g); err != nil {
		t.Fatalf("not JSON: %v: %s", err, out[0])
	}
	return g
}

func TestServeHTTPPassesRequestToNext(t *testing.T) {
	called := false
	next := func(rw http.ResponseWriter, _ *http.Request) {
		called = true
		rw.WriteHeader(http.StatusTeapot)
	}
	rec, _ := serve(t, testConfig(), next, httptest.NewRequest(http.MethodGet, "/", nil))
	if !called {
		t.Fatal("next handler was not called")
	}
	if rec.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusTeapot)
	}
}

func TestMessageFieldsAndTypes(t *testing.T) {
	config := testConfig()
	config.Host = "proxy-1"
	config.StaticFields = map[string]string{"environment": "test", "router": "web"}
	req := httptest.NewRequest(http.MethodPost, "https://example.org:8443/a/b", strings.NewReader("12345"))
	req.Header.Set("User-Agent", "probe/1.0")
	req.Header.Set("X-Request-Id", "req-1")
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	_, out := serve(t, config, func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusCreated)
		_, _ = rw.Write([]byte("hello"))
	}, req)
	g := decode(t, out)

	want := map[string]interface{}{
		"version": "1.1", "host": "proxy-1", "short_message": "POST /a/b 201", "level": 6.0,
		"_request_method": "POST", "_request_path": "/a/b", "_request_protocol": "HTTP/1.1",
		"_request_scheme": "https", "_request_host": "example.org", "_request_size": 5.0,
		"_status": 201.0, "_response_size": 5.0, "_user_agent": "probe/1.0", "_request_id": "req-1",
		"_tls_version": "TLS 1.3", "_tls_cipher": "TLS_AES_128_GCM_SHA256", "_middleware": "gelf",
		"_environment": "test", "_router": "web", "_client_ip": "192.0.2.0",
	}
	for k, v := range want {
		if g[k] != v {
			t.Errorf("%s = %#v, want %#v", k, g[k], v)
		}
	}
	for _, k := range []string{"timestamp", "_duration_ms"} {
		if _, ok := g[k].(float64); !ok {
			t.Errorf("%s = %#v, want a number", k, g[k])
		}
	}
	if len(g) != len(want)+2 {
		t.Errorf("%d fields, want %d: %v", len(g), len(want)+2, g)
	}
	if _, ok := g["full_message"]; ok {
		t.Error("full_message is sent")
	}
}

func TestFieldsSelectsAdditionalFields(t *testing.T) {
	config := testConfig()
	config.Fields = []string{"status"}
	_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, httptest.NewRequest(http.MethodGet, "/", nil))
	g := decode(t, out)
	for k := range g {
		if strings.HasPrefix(k, "_") && k != "_status" {
			t.Errorf("unselected field %s sent", k)
		}
	}
}

func TestUserAgentFollowsHeadersInclude(t *testing.T) {
	config := testConfig()
	config.Headers.Include = []string{"referer"}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "probe/1.0")
	_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
	if _, ok := decode(t, out)["_user_agent"]; ok {
		t.Error("_user_agent sent without User-Agent in headers.include")
	}
}

func TestLevelAndDefaultStatus(t *testing.T) {
	for _, c := range []struct {
		status, want int
	}{{0, 6}, {200, 6}, {302, 6}, {404, 4}, {499, 4}, {500, 3}, {503, 3}} {
		next := func(rw http.ResponseWriter, _ *http.Request) {
			if c.status != 0 {
				rw.WriteHeader(c.status)
			}
		}
		g := decode(t, func() [][]byte {
			_, out := serve(t, testConfig(), next, httptest.NewRequest(http.MethodGet, "/", nil))
			return out
		}())
		status := c.status
		if status == 0 {
			status = 200
		}
		if g["level"] != float64(c.want) || g["_status"] != float64(status) {
			t.Errorf("status %d: level %v, _status %v; want %d, %d", c.status, g["level"], g["_status"], c.want, status)
		}
	}
}

func TestLogsRequestAsItArrived(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/before", nil)
	req.Header.Set("User-Agent", "before")
	_, out := serve(t, testConfig(), func(_ http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/after"
		r.Method = http.MethodPut
		r.Header.Set("User-Agent", "after")
	}, req)
	g := decode(t, out)
	if g["_request_path"] != "/before" || g["_request_method"] != "GET" || g["_user_agent"] != "before" {
		t.Errorf("logged the changed request: %v", g)
	}
}

func TestPanicInCaptureLetsRequestThrough(t *testing.T) {
	called := false
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL = nil // capture panics on req.URL.Path
	_, out := serve(t, testConfig(), func(http.ResponseWriter, *http.Request) { called = true }, req)
	if !called || len(out) != 0 {
		t.Errorf("called %v, %d messages; want the request through and no message", called, len(out))
	}
}

func TestPanicAfterNextIsContained(t *testing.T) {
	h, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), testConfig(), "gelf")
	if err != nil {
		t.Fatal(err)
	}
	m := h.(*Middleware)
	m.emit = func(*record) { panic("boom") }
	before := atomic.LoadInt64(&m.sender.panics) // the sender is shared with other tests
	m.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if n := atomic.LoadInt64(&m.sender.panics) - before; n != 1 {
		t.Errorf("panics +%d, want +1", n)
	}
}

func TestPanicFromNextPropagatesWithoutMessage(t *testing.T) {
	// http.ErrAbortHandler while the client is still there: the backend broke off, not the client.
	for _, value := range []interface{}{"next", errors.New("other"), http.ErrAbortHandler} {
		m, out := collect(t, testConfig(), func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte("partial"))
			panic(value)
		})
		if p := servePanicking(m, httptest.NewRequest(http.MethodGet, "/", nil)); p != value {
			t.Errorf("recovered %#v, want %#v passed on unchanged", p, value)
		}
		if len(*out) != 0 {
			t.Errorf("panic %v: %d messages, want none", value, len(*out))
		}
	}
}

func TestClientAbortIsLoggedAndPassedOn(t *testing.T) {
	m, out := collect(t, testConfig(), func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusAccepted)
		_, _ = rw.Write([]byte("partial"))
		time.Sleep(5 * time.Millisecond)
		panic(http.ErrAbortHandler)
	})
	if p := servePanicking(m, abortedRequest()); p != http.ErrAbortHandler {
		t.Fatalf("recovered %#v, want http.ErrAbortHandler passed on unchanged", p)
	}
	g := decode(t, *out)
	if g["_aborted"] != 1.0 || g["_status"] != 202.0 || g["_response_size"] != 7.0 || g["short_message"] != "GET /stream 202" {
		t.Errorf("message %v, want _aborted 1, status 202 and 7 bytes", g)
	}
	if d, _ := g["_duration_ms"].(float64); d < 5 {
		t.Errorf("_duration_ms = %v, want the time until the abort", g["_duration_ms"])
	}
}

func TestClientAbortBeforeAnyStatusIs499(t *testing.T) {
	m, out := collect(t, testConfig(), func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if p := servePanicking(m, abortedRequest()); p != http.ErrAbortHandler {
		t.Fatalf("recovered %#v, want http.ErrAbortHandler", p)
	}
	g := decode(t, *out)
	if g["_aborted"] != 1.0 || g["_status"] != 499.0 || g["level"] != 4.0 || g["_response_size"] != 0.0 {
		t.Errorf("message %v, want _aborted 1, status 499, level 4 and 0 bytes", g)
	}
}

func TestClientGoneWithoutPanicIsNotAborted(t *testing.T) {
	m, out := collect(t, testConfig(), func(http.ResponseWriter, *http.Request) {})
	m.ServeHTTP(httptest.NewRecorder(), abortedRequest())
	if _, ok := decode(t, *out)["_aborted"]; ok {
		t.Error("_aborted sent for a request that next completed")
	}
}

func TestClientAbortIsPassedOnWhenEnqueueingPanics(t *testing.T) {
	m, _ := collect(t, testConfig(), func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	m.emit = func(*record) { panic("boom") }
	before := atomic.LoadInt64(&m.sender.panics) // the sender is shared with other tests
	if p := servePanicking(m, abortedRequest()); p != http.ErrAbortHandler {
		t.Errorf("recovered %#v, want http.ErrAbortHandler", p)
	}
	if n := atomic.LoadInt64(&m.sender.panics) - before; n != 1 {
		t.Errorf("panics +%d, want +1", n)
	}
}

func TestTruncate(t *testing.T) {
	for _, c := range []struct {
		s    string
		n    int
		want string
	}{{"abc", 5, "abc"}, {"abc", 2, "ab"}, {"aä", 2, "a"}, {"aä", 3, "aä"}, {"€", 2, ""}, {"abc", -1, ""}} {
		if got := truncate(c.s, c.n); got != c.want || !utf8.ValidString(got) {
			t.Errorf("truncate(%q, %d) = %q, want %q", c.s, c.n, got, c.want)
		}
	}
}

func TestMaxFieldBytes(t *testing.T) {
	config := testConfig()
	config.MaxFieldBytes = 10
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", strings.Repeat("ü", 20))
	_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
	if ua := decode(t, out)["_user_agent"]; ua != strings.Repeat("ü", 5) {
		t.Errorf("_user_agent = %q", ua)
	}
}

func TestMaxMessageBytesCutsHeadersFirstThenPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/"+strings.Repeat("p", 300), nil)
	req.Header.Set("User-Agent", strings.Repeat("u", 300))
	base := testConfig()
	base.Host = "h"
	_, out := serve(t, base, func(http.ResponseWriter, *http.Request) {}, req)
	full := len(out[0])

	for _, c := range []struct {
		name     string
		limit    int
		ua, path bool // still complete
	}{{"headers only", full - 100, false, true}, {"headers and path", full - 500, false, false}} {
		config := testConfig()
		config.Host = "h"
		config.MaxMessageBytes = c.limit
		r := req.Clone(context.Background())
		_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, r)
		if len(out[0]) > c.limit {
			t.Errorf("%s: %d bytes over the limit %d", c.name, len(out[0]), c.limit)
		}
		g := decode(t, out)
		ua, _ := g["_user_agent"].(string)
		path, _ := g["_request_path"].(string)
		if (len(ua) == 300) != c.ua || (len(path) == 301) != c.path {
			t.Errorf("%s: user agent %d bytes, path %d bytes", c.name, len(ua), len(path))
		}
	}
}

// TestMessageTooLargeIsDropped: the sender goroutine renders the record and counts a message
// that stays over maxMessageBytes; nothing is sent.
func TestMessageTooLargeIsDropped(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	config := testConfig()
	config.Address = l.LocalAddr().String()
	config.MaxMessageBytes = 50
	h, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), config, "gelf")
	if err != nil {
		t.Fatal(err)
	}
	s := h.(*Middleware).sender
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	eventually(t, "tooLarge counted", func() bool { return atomic.LoadInt64(&s.tooLarge) == 1 })
	if got := receive(t, l, 100*time.Millisecond); got != nil {
		t.Errorf("received %q", got)
	}
}

func TestInvalidConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"static name with space": func(c *Config) { c.StaticFields = map[string]string{"a b": "x"} },
		"static name id":         func(c *Config) { c.StaticFields = map[string]string{"id": "x"} },
		"static name of a field": func(c *Config) { c.StaticFields = map[string]string{"status": "x"} },
		"unknown field":          func(c *Config) { c.Fields = []string{"nope"} },
		"zero maxMessageBytes":   func(c *Config) { c.MaxMessageBytes = 0 },
		"negative maxFieldBytes": func(c *Config) { c.MaxFieldBytes = -1 },
	} {
		config := testConfig()
		change(config)
		if _, err := New(context.Background(), http.NotFoundHandler(), config, "gelf"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	config := testConfig()
	config.StaticFields = map[string]string{"facility": "x", "a.b-c_1": "y"}
	if _, err := New(context.Background(), http.NotFoundHandler(), config, "gelf"); err != nil {
		t.Errorf("valid static fields refused: %v", err)
	}
}

// hijackRecorder is a ResponseRecorder that can be hijacked.
type hijackRecorder struct {
	*httptest.ResponseRecorder
	hijacked bool
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return nil, nil, nil
}

func TestResponseWriterPassesInterfacesOn(t *testing.T) {
	rec := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	w := &responseWriter{ResponseWriter: rec}
	if _, _, err := http.NewResponseController(w).Hijack(); err != nil || !rec.hijacked {
		t.Fatalf("hijack: %v, reached %v", err, rec.hijacked)
	}
	if status, size := w.result(); status != 101 || size != 0 {
		t.Errorf("after hijack: %d, %d; want 101, 0", status, size)
	}

	rec2 := httptest.NewRecorder()
	w = &responseWriter{ResponseWriter: rec2}
	w.Header().Set("Content-Length", "3") // no flush on write, so the flush below is Flush's
	_, _ = w.Write([]byte("abc"))
	if rec2.Flushed {
		t.Fatal("flushed before Flush")
	}
	if err := http.NewResponseController(w).Flush(); err != nil || !rec2.Flushed {
		t.Fatalf("flush: %v, reached %v", err, rec2.Flushed)
	}
	if w.Unwrap() != rec2 {
		t.Error("Unwrap does not return the wrapped writer")
	}
	if status, size := w.result(); status != 200 || size != 3 {
		t.Errorf("result %d, %d; want 200, 3", status, size)
	}
	if _, _, err := w.Hijack(); err == nil {
		t.Error("hijack of a writer without http.Hijacker succeeded")
	}
}

func TestWriteFlushesOnlyResponsesOfUnknownLength(t *testing.T) {
	for _, length := range []string{"", "3"} {
		rec := httptest.NewRecorder()
		w := &responseWriter{ResponseWriter: rec}
		if length != "" {
			w.Header().Set("Content-Length", length)
		}
		_, _ = w.Write([]byte("abc"))
		if rec.Flushed != (length == "") {
			t.Errorf("Content-Length %q: flushed %v", length, rec.Flushed)
		}
	}
}
