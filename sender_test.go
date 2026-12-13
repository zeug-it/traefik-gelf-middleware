package traefik_gelf_middleware

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// shorten sets the sender timings for the senders a test creates.
func shorten(t *testing.T, idle, interval time.Duration, out io.Writer) {
	t.Helper()
	oldIdle, oldInterval, oldOut := idleTimeout, reportInterval, reportOutput
	idleTimeout, reportInterval, reportOutput = idle, interval, out
	t.Cleanup(func() { idleTimeout, reportInterval, reportOutput = oldIdle, oldInterval, oldOut })
}

// listen opens a UDP listener on a free local port; every test gets its own target and sender.
func listen(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newSender(t *testing.T, address string, change func(*Config)) *sender {
	t.Helper()
	c := testConfig()
	c.Address = address
	if change != nil {
		change(c)
	}
	s, err := senderFor(c)
	if err != nil {
		t.Fatal(err)
	}
	s.render = plain // before the first enqueue starts the goroutine
	return s
}

// plain stands in for render in senders from newSender: the record's path is the message.
func plain(r *record) []byte { return []byte(r.path) }

// enqueue queues msg on a sender from newSender.
func enqueue(s *sender, msg []byte) { s.enqueue(&record{path: string(msg)}) }

// receive reads one datagram; nil after the timeout.
func receive(t *testing.T, c *net.UDPConn, timeout time.Duration) []byte {
	t.Helper()
	b := make([]byte, 65536)
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	return b[:n]
}

// eventually polls cond for up to two seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

// unchunk checks the GELF chunk headers and joins the payloads.
func unchunk(t *testing.T, chunks [][]byte) []byte {
	t.Helper()
	var joined []byte
	for i, c := range chunks {
		if len(c) < chunkHeader || c[0] != 0x1e || c[1] != 0x0f {
			t.Fatalf("chunk %d: no GELF chunk header", i)
		}
		if !bytes.Equal(c[2:10], chunks[0][2:10]) {
			t.Errorf("chunk %d: message id differs", i)
		}
		if int(c[10]) != i || int(c[11]) != len(chunks) {
			t.Errorf("chunk %d: sequence %d of %d, want %d of %d", i, c[10], c[11], i, len(chunks))
		}
		joined = append(joined, c[chunkHeader:]...)
	}
	return joined
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestUDPSendsOneDatagram(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	s := newSender(t, l.LocalAddr().String(), nil)
	enqueue(s, []byte(`{"version":"1.1"}`))
	if got := receive(t, l, 2*time.Second); string(got) != `{"version":"1.1"}` {
		t.Errorf("received %q", got)
	}
}

func TestUDPGzip(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	s := newSender(t, l.LocalAddr().String(), func(c *Config) { c.UDP.Compression = "gzip" })
	msg := []byte(`{"version":"1.1","short_message":"` + strings.Repeat("x", 3000) + `"}`)
	enqueue(s, msg)
	got := receive(t, l, 2*time.Second)
	if len(got) < 2 || got[0] != 0x1f || got[1] != 0x8b {
		t.Fatalf("no gzip magic bytes: % x", got[:2])
	}
	r, err := gzip.NewReader(bytes.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Errorf("gunzip: %v, equal %v", err, bytes.Equal(plain, msg))
	}
}

func TestUDPChunksLargeMessages(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	s := newSender(t, l.LocalAddr().String(), func(c *Config) { c.UDP.ChunkSize = 100 })
	msg := bytes.Repeat([]byte("0123456789"), 50) // 500 bytes: 6 chunks of 88 bytes payload
	enqueue(s, msg)
	var chunks [][]byte
	for len(chunks) < 6 {
		c := receive(t, l, 2*time.Second)
		if c == nil {
			t.Fatalf("%d chunks received, want 6", len(chunks))
		}
		if len(c) > 100 {
			t.Errorf("datagram of %d bytes over chunkSize", len(c))
		}
		chunks = append(chunks, c)
	}
	if got := unchunk(t, chunks); !bytes.Equal(got, msg) {
		t.Errorf("reassembled %q", got)
	}
}

func TestChunkLimits(t *testing.T) {
	const size = 32 // payload 20 bytes per chunk
	for _, c := range []struct{ length, chunks int }{
		{size, 1}, {size + 1, 2}, {40, 2}, {41, 3}, {20 * 128, 128}, {20*128 + 1, 0},
	} {
		msg := bytes.Repeat([]byte{'m'}, c.length)
		got, err := chunk(msg, size)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case len(got) != c.chunks:
			t.Errorf("%d bytes: %d chunks, want %d", c.length, len(got), c.chunks)
		case c.chunks == 1:
			if !bytes.Equal(got[0], msg) {
				t.Errorf("%d bytes: single datagram differs", c.length)
			}
		case c.chunks > 1:
			if !bytes.Equal(unchunk(t, got), msg) {
				t.Errorf("%d bytes: chunks do not join to the message", c.length)
			}
		}
	}
}

func TestMoreThan128ChunksIsDropped(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	s := newSender(t, l.LocalAddr().String(), func(c *Config) { c.UDP.ChunkSize = 13 }) // 1 byte per chunk
	enqueue(s, bytes.Repeat([]byte{'m'}, 129))
	eventually(t, "tooLarge counted", func() bool { return atomic.LoadInt64(&s.tooLarge) == 1 })
	if got := receive(t, l, 100*time.Millisecond); got != nil {
		t.Errorf("received %q", got)
	}
}

func TestFullQueueDoesNotDelayRequests(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	for name, next := range map[string]http.HandlerFunc{
		"completed": func(http.ResponseWriter, *http.Request) {},
		"aborted":   func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		t.Run(name, func(t *testing.T) {
			config := testConfig()
			config.Address = listen(t).LocalAddr().String()
			config.QueueSize = 1
			h, err := New(context.Background(), next, config, "gelf")
			if err != nil {
				t.Fatal(err)
			}
			s := h.(*Middleware).sender
			release := make(chan struct{})
			s.write = func([]byte) { <-release } // set before the goroutine starts
			defer close(release)

			start := time.Now()
			for i := 0; i < 100; i++ {
				if p := servePanicking(h, abortedRequest()); name == "aborted" && p != http.ErrAbortHandler {
					t.Fatalf("recovered %#v, want http.ErrAbortHandler", p)
				}
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("100 requests took %v with a blocked sender", d)
			}
			// One message is being written, one waits in the queue, the rest is dropped.
			if n := atomic.LoadInt64(&s.queueFull); n < 98 {
				t.Errorf("queueFull = %d, want at least 98", n)
			}
		})
	}
}

func TestSendersAreSharedPerTransport(t *testing.T) {
	newMiddleware := func(change func(*Config)) *Middleware {
		c := testConfig()
		c.Address = "127.0.0.1:12299"
		change(c)
		h, err := New(context.Background(), http.NotFoundHandler(), c, "gelf")
		if err != nil {
			t.Fatal(err)
		}
		return h.(*Middleware)
	}
	a := newMiddleware(func(*Config) {})
	b := newMiddleware(func(c *Config) { c.Host = "other"; c.StaticFields = map[string]string{"router": "b"} })
	if a.sender != b.sender {
		t.Error("two middlewares with the same transport have different senders")
	}
	for name, change := range map[string]func(*Config){
		"address":     func(c *Config) { c.Address = "127.0.0.1:12298" },
		"queueSize":   func(c *Config) { c.QueueSize = 5 },
		"chunkSize":   func(c *Config) { c.UDP.ChunkSize = 1000 },
		"compression": func(c *Config) { c.UDP.Compression = "gzip" },
		"tcp":         func(c *Config) { c.Protocol = "tcp" },
		"tls":         func(c *Config) { c.Protocol = "tcp"; c.TLS.Enabled = true },
		"serverName":  func(c *Config) { c.Protocol = "tcp"; c.TLS.ServerName = "gelf.test" },
		"connect":     func(c *Config) { c.ConnectTimeout = "3s" },
		"write":       func(c *Config) { c.WriteTimeout = "3s" },
		"backoff":     func(c *Config) { c.ReconnectBackoffMax = "1m" },
	} {
		if newMiddleware(change).sender == a.sender {
			t.Errorf("other %s, same sender", name)
		}
	}
}

func TestIdleSenderStopsAndRestarts(t *testing.T) {
	shorten(t, 50*time.Millisecond, time.Minute, io.Discard)
	base := runtime.NumGoroutine()
	l := listen(t)
	s := newSender(t, l.LocalAddr().String(), nil)
	for round := 1; round <= 2; round++ {
		enqueue(s, []byte("hello"))
		if got := receive(t, l, 2*time.Second); string(got) != "hello" {
			t.Fatalf("round %d: received %q", round, got)
		}
		eventually(t, "sender stopped", func() bool { return atomic.LoadInt32(&s.running) == 0 })
		// No goroutine left behind: the count returns to the value before the sender existed.
		eventually(t, "goroutines back", func() bool { return runtime.NumGoroutine() <= base })
	}
}

func TestSenderRestartsAfterPanic(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	s := newSender(t, l.LocalAddr().String(), nil)
	s.write = func(msg []byte) {
		if string(msg) == "boom" {
			panic("boom")
		}
		s.writeUDP(msg)
	}
	enqueue(s, []byte("boom"))
	enqueue(s, []byte("after"))
	if got := receive(t, l, 2*time.Second); string(got) != "after" {
		t.Errorf("received %q after the panic", got)
	}
	if n := atomic.LoadInt64(&s.panics); n != 1 {
		t.Errorf("panics = %d, want 1", n)
	}
}

// TestPanicInRenderRestartsSender: a panic while masking or encoding loses only that record; the
// sender counts it and goes on with the next one.
func TestPanicInRenderRestartsSender(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	config := testConfig()
	config.Address = l.LocalAddr().String()
	h, err := New(context.Background(), http.NotFoundHandler(), config, "gelf")
	if err != nil {
		t.Fatal(err)
	}
	s := h.(*Middleware).sender
	s.enqueue(&record{}) // no middleware: render panics
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/after", nil))
	if got := receive(t, l, 2*time.Second); !strings.Contains(string(got), `"short_message":"GET /after 404"`) {
		t.Errorf("received %q after the panic", got)
	}
	if n := atomic.LoadInt64(&s.panics); n != 1 {
		t.Errorf("panics = %d, want 1", n)
	}
}

func TestWriteErrorsAreCountedAndTheSocketReopened(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listen(t)
	addr := l.LocalAddr().(*net.UDPAddr)
	config := testConfig()
	config.Address = addr.String()
	h, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusAccepted)
	}), config, "gelf")
	if err != nil {
		t.Fatal(err)
	}
	s := h.(*Middleware).sender
	_ = l.Close()

	// The closed port answers with ICMP unreachable; the socket reports it on a later write.
	eventually(t, "send error counted", func() bool {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status %d, want 202", rec.Code)
		}
		return atomic.LoadInt64(&s.sendErrors) > 0
	})

	l2, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	eventually(t, "message after reopening", func() bool {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		return strings.Contains(string(receive(t, l2, 50*time.Millisecond)), `"short_message":"GET / 202"`)
	})
}

func TestReportIsLimitedAndWithoutRequestData(t *testing.T) {
	out := &safeBuffer{}
	shorten(t, time.Second, 300*time.Millisecond, out)
	config := testConfig()
	config.Address = listen(t).LocalAddr().String()
	config.UDP.ChunkSize = 13  // every message needs more than 128 chunks
	config.Query.Mode = "drop" // no start warning in out
	h, err := New(context.Background(), http.NotFoundHandler(), config, "gelf")
	if err != nil {
		t.Fatal(err)
	}
	s := h.(*Middleware).sender
	request := func() {
		req := httptest.NewRequest(http.MethodGet, "/private-path?token=private", nil)
		req.Header.Set("User-Agent", "private-agent")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	for i := 0; i < 20; i++ {
		request()
	}
	eventually(t, "20 drops counted", func() bool { return atomic.LoadInt64(&s.tooLarge) == 20 })
	if n := strings.Count(out.String(), "\n"); n != 1 {
		t.Fatalf("%d report lines, want 1: %s", n, out)
	}
	time.Sleep(350 * time.Millisecond)
	request()
	eventually(t, "second report", func() bool { return strings.Count(out.String(), "\n") == 2 })
	report := out.String()
	if !strings.Contains(report, "too large 21") {
		t.Errorf("report lacks the counter: %s", report)
	}
	if strings.Contains(report, "private") {
		t.Errorf("report contains request data: %s", report)
	}
}

func TestInvalidTransportConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"no address":         func(c *Config) { c.Address = "" },
		"no port":            func(c *Config) { c.Address = "graylog" },
		"no host":            func(c *Config) { c.Address = ":12201" },
		"port 0":             func(c *Config) { c.Address = "graylog:0" },
		"port too high":      func(c *Config) { c.Address = "graylog:70000" },
		"port name":          func(c *Config) { c.Address = "graylog:gelf" },
		"protocol http":      func(c *Config) { c.Protocol = "http" },
		"queueSize 0":        func(c *Config) { c.QueueSize = 0 },
		"chunkSize 12":       func(c *Config) { c.UDP.ChunkSize = 12 },
		"chunkSize 8193":     func(c *Config) { c.UDP.ChunkSize = 8193 },
		"compression zlib":   func(c *Config) { c.UDP.Compression = "zlib" },
		"compression empty":  func(c *Config) { c.UDP.Compression = "" },
		"tls with udp":       func(c *Config) { c.TLS.Enabled = true },
		"missing caFile":     func(c *Config) { tlsTCP(c); c.TLS.CAFile = "/nonexistent/ca.pem" },
		"caFile without PEM": func(c *Config) { tlsTCP(c); c.TLS.CAFile = "sender.go" },
		"connectTimeout 0":   func(c *Config) { c.ConnectTimeout = "0s" },
		"writeTimeout -1s":   func(c *Config) { c.WriteTimeout = "-1s" },
		"writeTimeout empty": func(c *Config) { c.WriteTimeout = "" },
		"backoff no unit":    func(c *Config) { c.ReconnectBackoffMax = "30" },
		"tcp queueSize 0":    func(c *Config) { c.Protocol = "tcp"; c.QueueSize = 0 },
	} {
		c := testConfig()
		change(c)
		if _, err := New(context.Background(), http.NotFoundHandler(), c, "gelf"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for name, change := range map[string]func(*Config){
		"chunkSize 13":   func(c *Config) { c.UDP.ChunkSize = 13 },
		"chunkSize 8192": func(c *Config) { c.UDP.ChunkSize = 8192 },
		"gzip":           func(c *Config) { c.UDP.Compression = "gzip" },
		"ipv6":           func(c *Config) { c.Address = "[::1]:12201" },
		"tcp":            func(c *Config) { c.Protocol = "tcp" },
		"tls":            tlsTCP,
		// udp settings are ignored with tcp
		"tcp ignores udp": func(c *Config) { c.Protocol = "tcp"; c.UDP.ChunkSize = 1; c.UDP.Compression = "zlib" },
		"durations":       func(c *Config) { c.ConnectTimeout, c.WriteTimeout, c.ReconnectBackoffMax = "500ms", "1m", "1h" },
	} {
		c := testConfig()
		change(c)
		if _, err := New(context.Background(), http.NotFoundHandler(), c, "gelf"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func tlsTCP(c *Config) { c.Protocol = "tcp"; c.TLS.Enabled = true }

// tcpListener accepts GELF TCP connections and delivers every null-terminated message, without
// the null byte, on msgs; conns receives each accepted connection.
type tcpListener struct {
	net.Listener
	msgs  chan string
	conns chan net.Conn
}

func listenTCP(t *testing.T, config *tls.Config) *tcpListener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveTCP(t, l, config)
}

func serveTCP(t *testing.T, l net.Listener, config *tls.Config) *tcpListener {
	t.Helper()
	if config != nil {
		l = tls.NewListener(l, config)
	}
	tl := &tcpListener{Listener: l, msgs: make(chan string, 100), conns: make(chan net.Conn, 10)}
	t.Cleanup(func() {
		_ = l.Close()
		for len(tl.conns) > 0 {
			_ = (<-tl.conns).Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			tl.conns <- c
			go func() {
				r := bufio.NewReader(c)
				for {
					m, err := r.ReadString(0)
					if err != nil {
						return
					}
					tl.msgs <- strings.TrimSuffix(m, "\x00")
				}
			}()
		}
	}()
	return tl
}

// next returns the next message; "" after the timeout.
func (tl *tcpListener) next(timeout time.Duration) string {
	select {
	case m := <-tl.msgs:
		return m
	case <-time.After(timeout):
		return ""
	}
}

func tcpSender(t *testing.T, address string, change func(*Config)) *sender {
	t.Helper()
	return newSender(t, address, func(c *Config) {
		c.Protocol = "tcp"
		c.ConnectTimeout, c.WriteTimeout, c.ReconnectBackoffMax = "1s", "200ms", "20ms"
		if change != nil {
			change(c)
		}
	})
}

func TestTCPFramesMessagesWithNullBytes(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listenTCP(t, nil)
	s := tcpSender(t, l.Addr().String(), nil)
	long := strings.Repeat("x", 100000) // tcp has no chunks, no size limit of its own
	for _, m := range []string{"one", "two", long} {
		enqueue(s, []byte(m))
	}
	for _, want := range []string{"one", "two", long} {
		if got := l.next(2 * time.Second); got != want {
			t.Fatalf("received %.20q, want %.20q", got, want)
		}
	}
	if len(l.conns) != 1 {
		t.Errorf("%d connections, want 1", len(l.conns))
	}
}

func TestNextBackoff(t *testing.T) {
	var got []time.Duration
	wait := time.Duration(0)
	for i := 0; i < 7; i++ {
		wait = nextBackoff(wait, 30*time.Second)
		got = append(got, wait)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("backoff %v, want seconds %v", got, want)
		}
	}
	if w := nextBackoff(0, 20*time.Millisecond); w != 20*time.Millisecond {
		t.Errorf("backoff %v over max 20ms", w)
	}
}

// TestTCPReconnects: the server closes the connection and the listener, then listens again on the
// same port. Writes and connection attempts fail meanwhile and are counted; then a new connection
// delivers the messages again.
func TestTCPReconnects(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l := listenTCP(t, nil)
	addr := l.Addr().String()
	s := tcpSender(t, addr, nil)
	enqueue(s, []byte("before"))
	if got := l.next(2 * time.Second); got != "before" {
		t.Fatalf("received %q", got)
	}
	_ = l.Close()
	_ = (<-l.conns).Close()
	// The first write after the close often still succeeds: that message is lost without an error.
	eventually(t, "send error counted", func() bool {
		enqueue(s, []byte("lost"))
		time.Sleep(10 * time.Millisecond)
		return atomic.LoadInt64(&s.sendErrors) >= 2 // a write and a connection attempt failed
	})
	nl, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	l2 := serveTCP(t, nl, nil)
	eventually(t, "message after reconnecting", func() bool {
		enqueue(s, []byte("after"))
		return l2.next(50*time.Millisecond) == "after"
	})
}

// TestTCPWriteTimeout: a receiver that never reads fills the socket buffers; the write deadline
// ends the write, the message is counted and the connection closed.
func TestTCPWriteTimeout(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c // never read
		}
	}()
	defer func() {
		for len(accepted) > 0 {
			_ = (<-accepted).Close()
		}
	}()
	s := tcpSender(t, l.Addr().String(), func(c *Config) { c.WriteTimeout = "100ms" })
	big := bytes.Repeat([]byte("x"), 4<<20)
	start := time.Now()
	eventually(t, "write timeout counted", func() bool {
		if len(s.queue) == 0 {
			enqueue(s, big)
		}
		return atomic.LoadInt64(&s.sendErrors) > 0
	})
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("write timeout after %v", d)
	}
}

func TestTCPDeadTargetDropsWithoutDelayingRequests(t *testing.T) {
	out := &safeBuffer{}
	shorten(t, time.Second, time.Minute, out)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close() // nothing listens: every connection attempt fails
	config := testConfig()
	config.Address = l.Addr().String()
	config.Protocol = "tcp"
	config.QueueSize = 1
	config.Query.Mode = "drop" // no start warning in out
	h, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), config, "gelf")
	if err != nil {
		t.Fatal(err)
	}
	s := h.(*Middleware).sender
	start := time.Now()
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, "/private-path?token=private", nil)
		req.Header.Set("User-Agent", "private-agent")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("100 requests took %v with a dead target", d)
	}
	// The first message fails at once, then the sender waits a second: the queue holds one.
	eventually(t, "losses counted", func() bool {
		return atomic.LoadInt64(&s.sendErrors) >= 1 && atomic.LoadInt64(&s.queueFull) >= 97
	})
	eventually(t, "report", func() bool { return strings.Contains(out.String(), "send errors") })
	if strings.Contains(out.String(), "private") {
		t.Errorf("report contains request data: %s", out)
	}
}

func TestTCPIdleSenderClosesTheConnection(t *testing.T) {
	shorten(t, 50*time.Millisecond, time.Minute, io.Discard)
	base := runtime.NumGoroutine()
	l := listenTCP(t, nil)
	s := tcpSender(t, l.Addr().String(), nil)
	for round := 1; round <= 2; round++ {
		enqueue(s, []byte("hello"))
		if got := l.next(2 * time.Second); got != "hello" {
			t.Fatalf("round %d: received %q", round, got)
		}
		c := <-l.conns
		eventually(t, "sender stopped", func() bool { return atomic.LoadInt32(&s.running) == 0 })
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("round %d: connection not closed by the idle sender: %v", round, err)
		}
		_ = c.Close()
		// base + the listener's accept loop; the reader goroutine ended with the connection
		eventually(t, "goroutines back", func() bool { return runtime.NumGoroutine() <= base+1 })
	}
}

// testCA creates a CA and a server certificate for 127.0.0.1 and gelf.test, at run time only.
func testCA(t *testing.T) (serverConfig *tls.Config, caFile string) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, serverKey := key(), key()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gelf test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	server := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gelf.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"gelf.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}}}, caFile
}

func TestTLS(t *testing.T) {
	serverConfig, caFile := testCA(t)
	for _, c := range []struct {
		name   string
		tls    TLSConfig
		arrive bool
	}{
		{"caFile", TLSConfig{CAFile: caFile}, true},
		{"caFile and serverName", TLSConfig{CAFile: caFile, ServerName: "gelf.test"}, true},
		{"wrong name", TLSConfig{CAFile: caFile, ServerName: "other.test"}, false},
		{"unknown ca", TLSConfig{}, false},
		{"insecureSkipVerify", TLSConfig{InsecureSkipVerify: true}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := &safeBuffer{}
			shorten(t, time.Second, time.Minute, out)
			l := listenTCP(t, serverConfig)
			config := testConfig()
			config.Address = l.Addr().String()
			config.Protocol, config.TLS = "tcp", c.tls
			config.TLS.Enabled = true
			config.Query.Mode = "drop"
			h, err := New(context.Background(), http.NotFoundHandler(), config, "gelf")
			if err != nil {
				t.Fatal(err)
			}
			s := h.(*Middleware).sender
			if v := s.tlsConfig.MinVersion; v != tls.VersionTLS12 {
				t.Errorf("MinVersion %x", v)
			}
			if warned := strings.Contains(out.String(), "insecureSkipVerify"); warned != c.tls.InsecureSkipVerify {
				t.Errorf("start warning %v, want %v: %q", warned, c.tls.InsecureSkipVerify, out)
			}
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/tls", nil))
			if c.arrive {
				if got := l.next(2 * time.Second); !strings.Contains(got, `"short_message":"GET /tls 404"`) {
					t.Errorf("received %q", got)
				}
				return
			}
			eventually(t, "handshake error counted", func() bool { return atomic.LoadInt64(&s.sendErrors) == 1 })
			if got := l.next(100 * time.Millisecond); got != "" {
				t.Errorf("received %q", got)
			}
		})
	}
}

// TestChangedCAFileGetsANewSender: the same CA content shares a sender; new content in the same
// file gets a new sender that trusts only the new CA, and the old sender closes its connection
// when idle.
func TestChangedCAFileGetsANewSender(t *testing.T) {
	shorten(t, 100*time.Millisecond, time.Minute, io.Discard)
	serverConfig, caFile := testCA(t)
	_, otherCAFile := testCA(t)
	l := listenTCP(t, serverConfig)
	newTLSSender := func() *sender {
		return tcpSender(t, l.Addr().String(), func(c *Config) { c.TLS = TLSConfig{Enabled: true, CAFile: caFile} })
	}
	old := newTLSSender()
	if newTLSSender() != old {
		t.Fatal("same CA content, different senders")
	}
	enqueue(old, []byte("old ca"))
	if got := l.next(2 * time.Second); got != "old ca" {
		t.Fatalf("received %q", got)
	}
	conn := <-l.conns

	other, err := os.ReadFile(otherCAFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, other, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTLSSender()
	if s == old {
		t.Fatal("changed CA content, same sender")
	}
	enqueue(s, []byte("new ca"))
	eventually(t, "server no longer trusted", func() bool { return atomic.LoadInt64(&s.sendErrors) == 1 })
	if got := l.next(100 * time.Millisecond); got != "" {
		t.Errorf("received %q with the new CA", got)
	}

	eventually(t, "old sender stopped", func() bool { return atomic.LoadInt32(&old.running) == 0 })
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("old connection not closed: %v", err)
	}
}
