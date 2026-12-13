package traefik_gelf_middleware

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// UDPConfig holds the settings of the UDP transport.
type UDPConfig struct {
	ChunkSize   int    `json:"chunkSize,omitempty"`
	Compression string `json:"compression,omitempty"`
}

// TLSConfig holds the TLS settings of the TCP transport. Client certificates (mTLS) are not
// supported.
type TLSConfig struct {
	Enabled            bool   `json:"enabled,omitempty"`
	CAFile             string `json:"caFile,omitempty"`
	ServerName         string `json:"serverName,omitempty"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify,omitempty"`
}

const (
	chunkHeader  = 12   // magic (2 bytes), message id (8), sequence number (1), count (1)
	maxChunkSize = 8192 // some Graylog components accept at most 8192 bytes per datagram
	// maxChunks is the GELF limit. A message that needs more chunks is dropped and counted: our
	// own rule, the GELF specification only forbids sending more.
	maxChunks = 128
)

// Read when a sender is created; tests shorten them.
var (
	idleTimeout              = 5 * time.Minute // must not be shorter than reportInterval, see stop
	reportInterval           = time.Minute
	reportOutput   io.Writer = os.Stderr // also receives the start warnings of New
)

// transport is the complete transport configuration; senders are shared per transport. The udp
// settings are ignored, but still part of the key, with tcp.
type transport struct {
	address, protocol, compression string
	queueSize, chunkSize           int
	tls                            TLSConfig
	connectTimeout, writeTimeout   time.Duration
	backoffMax                     time.Duration
	// caSum is the SHA-256 of the tls.caFile content: a changed CA gets a new sender, and the old
	// one with the old trust anchors closes its connection after idleTimeout.
	caSum [sha256.Size]byte
}

var (
	sendersMu sync.Mutex
	senders   = map[transport]*sender{}
)

// sender delivers the messages of all middleware instances with the same transport. Traefik
// builds new instances on every configuration reload and ends their context, so the sender
// belongs to the process: its goroutine stops after idleTimeout without messages and starts
// again with the next one. The map entry and the empty queue stay.
type sender struct {
	t        transport
	queue    chan *record         // raw records; masked and encoded only in the goroutine
	running  int32                // 1 while the goroutine runs
	render   func(*record) []byte // render; a field, so sender tests can queue plain messages
	write    func(msg []byte)     // the protocol's send; a field, so a test can make it panic
	idle     time.Duration
	interval time.Duration
	out      io.Writer

	// Losses and panics, also counted by the middleware.
	queueFull, sendErrors, tooLarge, panics int64

	// Only used by the goroutine.
	conn       net.Conn
	tlsConfig  *tls.Config   // nil without tls.enabled
	wait       time.Duration // tcp: pause before the next connection attempt, 0 after a success
	lastReport time.Time
	reported   int64
}

// senderFor validates the transport settings and returns the shared sender for them.
func senderFor(c *Config) (*sender, error) {
	t := transport{
		address: c.Address, protocol: c.Protocol, queueSize: c.QueueSize,
		chunkSize: c.UDP.ChunkSize, compression: c.UDP.Compression, tls: c.TLS,
	}
	var err error
	for _, d := range []struct {
		name, value string
		to          *time.Duration
	}{
		{"connectTimeout", c.ConnectTimeout, &t.connectTimeout},
		{"writeTimeout", c.WriteTimeout, &t.writeTimeout},
		{"reconnectBackoffMax", c.ReconnectBackoffMax, &t.backoffMax},
	} {
		// Strings: Traefik decodes the plugin configuration without a duration hook.
		if *d.to, err = time.ParseDuration(d.value); err != nil || *d.to <= 0 {
			return nil, fmt.Errorf("%s %q is not a positive duration such as 2s", d.name, d.value)
		}
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	// Read on every New, so a missing or broken CA file is reported at once and a changed one
	// changes the key.
	tlsConfig, err := t.tlsConfig()
	if err != nil {
		return nil, err
	}
	sendersMu.Lock()
	defer sendersMu.Unlock()
	s := senders[t]
	if s == nil {
		s = &sender{
			t: t, queue: make(chan *record, t.queueSize), render: render, tlsConfig: tlsConfig,
			idle: idleTimeout, interval: reportInterval, out: reportOutput,
		}
		s.write = s.writeUDP
		if t.protocol == "tcp" {
			s.write = s.writeTCP
		}
		senders[t] = s
	}
	return s, nil
}

// tlsConfig is nil without tls.enabled. An empty serverName lets crypto/tls take the host of
// address; without caFile the system roots verify the server. It sets t.caSum.
func (t *transport) tlsConfig() (*tls.Config, error) {
	if !t.tls.Enabled {
		return nil, nil
	}
	c := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         t.tls.ServerName,
		InsecureSkipVerify: t.tls.InsecureSkipVerify, //nolint:gosec // opt-in for tests, warned at start
	}
	if t.tls.CAFile != "" {
		pem, err := os.ReadFile(t.tls.CAFile)
		if err != nil {
			return nil, fmt.Errorf("tls.caFile: %w", err)
		}
		t.caSum = sha256.Sum256(pem)
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls.caFile %q holds no PEM certificate", t.tls.CAFile)
		}
	}
	return c, nil
}

func (t transport) validate() error {
	host, port, err := net.SplitHostPort(t.address)
	if err != nil || host == "" {
		return fmt.Errorf("address %q is not host:port", t.address)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("address %q has no valid port", t.address)
	}
	if t.queueSize <= 0 {
		return errors.New("queueSize must be positive")
	}
	switch t.protocol {
	case "tcp":
		return nil
	case "udp":
		if t.tls.Enabled {
			return errors.New("tls.enabled needs protocol tcp")
		}
	default:
		return fmt.Errorf("protocol %q is not udp or tcp", t.protocol)
	}
	if t.chunkSize <= chunkHeader || t.chunkSize > maxChunkSize {
		return fmt.Errorf("udp.chunkSize must be between %d and %d", chunkHeader+1, maxChunkSize)
	}
	if t.compression != "none" && t.compression != "gzip" {
		return fmt.Errorf("udp.compression %q is not none or gzip", t.compression)
	}
	return nil
}

// enqueue hands a raw record to the sender without blocking; a full queue drops it.
func (s *sender) enqueue(r *record) {
	select {
	case s.queue <- r:
	default:
		atomic.AddInt64(&s.queueFull, 1)
	}
	if atomic.LoadInt32(&s.running) == 0 && atomic.CompareAndSwapInt32(&s.running, 0, 1) {
		go s.run()
	}
}

func (s *sender) run() {
	for !s.serve() {
	}
}

// serve sends queued records until the sender is idle (true). After a panic, also one in render,
// it returns false, so run starts it again; the panic is counted, the record lost.
func (s *sender) serve() (idle bool) {
	defer func() {
		if recover() != nil {
			atomic.AddInt64(&s.panics, 1)
			s.report()
		}
	}()
	timer := time.NewTimer(s.idle)
	defer timer.Stop()
	for {
		select {
		case r := <-s.queue:
			s.send(r)
			s.report()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.idle)
		case <-timer.C:
			if s.stop() {
				return true
			}
			timer.Reset(s.idle)
		}
	}
}

// stop closes the socket and ends the goroutine, unless a message arrived meanwhile. The last
// report was at least idleTimeout ago, so the final one keeps the limit of one per interval.
func (s *sender) stop() bool {
	s.report()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	atomic.StoreInt32(&s.running, 0)
	// An enqueue that saw running == 1 before the store has left its message in the queue.
	return len(s.queue) == 0 || !atomic.CompareAndSwapInt32(&s.running, 0, 1)
}

// send masks and encodes a raw record and writes the message; a message that stays over
// maxMessageBytes is counted as too large.
func (s *sender) send(r *record) {
	msg := s.render(r)
	if msg == nil {
		atomic.AddInt64(&s.tooLarge, 1)
		return
	}
	s.write(msg)
}

// writeUDP sends one message as a datagram or as GELF chunks. Errors are only counted; the next
// message opens a new socket, which also resolves the name again.
func (s *sender) writeUDP(msg []byte) {
	if s.t.compression == "gzip" {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write(msg) // writes to a bytes.Buffer do not fail
		_ = w.Close()
		msg = b.Bytes()
	}
	datagrams, err := chunk(msg, s.t.chunkSize)
	if err != nil {
		atomic.AddInt64(&s.sendErrors, 1)
		return
	}
	if datagrams == nil {
		atomic.AddInt64(&s.tooLarge, 1)
		return
	}
	for _, d := range datagrams {
		if s.conn == nil {
			if s.conn, err = net.Dial("udp", s.t.address); err != nil {
				s.conn = nil
				atomic.AddInt64(&s.sendErrors, 1)
				return
			}
		}
		if _, err := s.conn.Write(d); err != nil {
			_ = s.conn.Close()
			s.conn = nil
			atomic.AddInt64(&s.sendErrors, 1)
			return
		}
	}
}

// writeTCP sends one message followed by a null byte, uncompressed (the null byte is the GELF TCP
// delimiter, so compressed data could break the framing). A failed connection attempt or write
// drops the message and closes the connection; the next message waits for the backoff and then
// connects again, resolving the name again. While the goroutine waits, the queue fills and drops.
func (s *sender) writeTCP(msg []byte) {
	if s.conn == nil {
		time.Sleep(s.wait)
		d := &net.Dialer{Timeout: s.t.connectTimeout}
		var err error
		if s.tlsConfig != nil {
			s.conn, err = tls.DialWithDialer(d, "tcp", s.t.address, s.tlsConfig) // timeout covers the handshake
		} else {
			s.conn, err = d.Dial("tcp", s.t.address)
		}
		if err != nil {
			s.conn = nil
			s.wait = nextBackoff(s.wait, s.t.backoffMax)
			atomic.AddInt64(&s.sendErrors, 1)
			return
		}
		s.wait = 0
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.t.writeTimeout))
	if _, err := s.conn.Write(append(msg, 0)); err != nil {
		_ = s.conn.Close()
		s.conn = nil
		s.wait = nextBackoff(s.wait, s.t.backoffMax)
		atomic.AddInt64(&s.sendErrors, 1)
	}
}

// nextBackoff doubles the wait, from one second up to max.
func nextBackoff(wait, max time.Duration) time.Duration {
	wait *= 2
	if wait < time.Second {
		wait = time.Second
	}
	if wait > max {
		wait = max
	}
	return wait
}

// chunk splits msg into datagrams of at most size bytes: the message itself if it fits, else
// GELF chunks. nil without error: more than maxChunks would be needed.
func chunk(msg []byte, size int) ([][]byte, error) {
	if len(msg) <= size {
		return [][]byte{msg}, nil
	}
	payload := size - chunkHeader
	n := (len(msg) + payload - 1) / payload
	if n > maxChunks {
		return nil, nil
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		end := (i + 1) * payload
		if end > len(msg) {
			end = len(msg)
		}
		c := make([]byte, 0, chunkHeader+end-i*payload)
		c = append(c, 0x1e, 0x0f)
		c = append(c, id...)
		c = append(c, byte(i), byte(n))
		out = append(out, append(c, msg[i*payload:end]...))
	}
	return out, nil
}

// report writes the loss counters to stderr: at most once per interval, only when they changed,
// and with the target only, never request data.
func (s *sender) report() {
	now := time.Now()
	if now.Sub(s.lastReport) < s.interval {
		return
	}
	q, e, l, p := atomic.LoadInt64(&s.queueFull), atomic.LoadInt64(&s.sendErrors),
		atomic.LoadInt64(&s.tooLarge), atomic.LoadInt64(&s.panics)
	if q+e+l+p == s.reported { // the counters only grow
		return
	}
	s.lastReport, s.reported = now, q+e+l+p
	_, _ = fmt.Fprintf(s.out, "gelf %s %s: dropped since start: queue full %d, send errors %d, too large %d; panics %d\n",
		s.t.protocol, s.t.address, q, e, l, p)
}
