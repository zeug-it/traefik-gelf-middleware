// Package traefik_gelf_middleware is a Traefik middleware plugin that logs HTTP requests as GELF.
//
// The package name is the one Traefik derives from the import path ("-" becomes "_"), so the
// manifest needs no basePkg.
package traefik_gelf_middleware

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"sync/atomic"
	"time"
)

// Config is the plugin configuration.
type Config struct {
	Address             string            `json:"address,omitempty"`
	Protocol            string            `json:"protocol,omitempty"`
	TLS                 TLSConfig         `json:"tls,omitempty"`
	ConnectTimeout      string            `json:"connectTimeout,omitempty"`
	WriteTimeout        string            `json:"writeTimeout,omitempty"`
	ReconnectBackoffMax string            `json:"reconnectBackoffMax,omitempty"`
	QueueSize           int               `json:"queueSize,omitempty"`
	UDP                 UDPConfig         `json:"udp,omitempty"`
	Host                string            `json:"host,omitempty"`
	StaticFields        map[string]string `json:"staticFields,omitempty"`
	Fields              []string          `json:"fields,omitempty"`
	Headers             HeadersConfig     `json:"headers,omitempty"`
	MaxMessageBytes     int               `json:"maxMessageBytes,omitempty"`
	MaxFieldBytes       int               `json:"maxFieldBytes,omitempty"`
	ClientIP            ClientIPConfig    `json:"clientIP,omitempty"`
	IPMasking           IPMaskingConfig   `json:"ipMasking,omitempty"`
	Query               QueryConfig       `json:"query,omitempty"`
	LogUser             bool              `json:"logUser,omitempty"`
}

// HeadersConfig selects the request headers that are logged.
type HeadersConfig struct {
	Include []string `json:"include,omitempty"`
	Redact  []string `json:"redact,omitempty"`
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{
		Protocol:            "udp",
		ConnectTimeout:      "2s",
		WriteTimeout:        "2s",
		ReconnectBackoffMax: "30s",
		QueueSize:           1000,
		UDP:                 UDPConfig{ChunkSize: 1420, Compression: "none"},
		Headers:             HeadersConfig{Include: []string{"User-Agent", "Referer"}},
		MaxMessageBytes:     65536,
		MaxFieldBytes:       2048,
		ClientIP:            ClientIPConfig{Source: "remoteAddr", XFFDepth: 1},
		IPMasking:           IPMaskingConfig{Mode: "mask", IPv4PrefixLength: 24, IPv6PrefixLength: 40},
		Query: QueryConfig{
			Mode:         "keep",
			RedactParams: []string{"token", "access_token", "code", "password", "email", "key", "signature"},
		},
	}
}

// knownFields are the additional GELF fields, named without the leading underscore; the list
// "fields" selects from them.
var knownFields = []string{
	"request_method", "request_path", "request_query", "request_protocol", "request_scheme",
	"request_host", "request_size", "status", "response_size", "duration_ms", "client_ip",
	"forwarded_for", "user_agent", "referer", "user", "tls_version", "tls_cipher", "request_id",
	"middleware", "aborted",
}

// fieldName is the GELF rule for additional field names.
var fieldName = regexp.MustCompile(`^[\w\.\-]*$`)

// Middleware logs every request it passes on to the next handler.
type Middleware struct {
	next            http.Handler
	name            string
	host            string
	static          map[string]string
	fields          map[string]bool
	privacy         *privacy
	maxMessageBytes int
	maxFieldBytes   int
	// emit receives each raw record: the shared sender's enqueue, replaced in tests.
	emit func(*record)
	// sender also counts the middleware's losses for its report.
	sender *sender
}

// New creates the middleware. An invalid configuration is an error, so a typo does not go unnoticed.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config.MaxMessageBytes <= 0 || config.MaxFieldBytes <= 0 {
		return nil, errors.New("maxMessageBytes and maxFieldBytes must be positive")
	}
	s, err := senderFor(config)
	if err != nil {
		return nil, err
	}
	if s.tlsConfig != nil && s.tlsConfig.InsecureSkipVerify {
		warn(name, "tls.insecureSkipVerify does not verify the server certificate; only for tests")
	}
	m := &Middleware{
		next:            next,
		name:            name,
		host:            config.Host,
		static:          map[string]string{},
		fields:          map[string]bool{},
		maxMessageBytes: config.MaxMessageBytes,
		maxFieldBytes:   config.MaxFieldBytes,
		emit:            s.enqueue,
		sender:          s,
	}
	if m.host == "" {
		h, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("host is not set and the hostname is unknown: %w", err)
		}
		m.host = h
	}

	known := map[string]bool{}
	for _, f := range knownFields {
		known[f] = true
	}
	selected := config.Fields
	if len(selected) == 0 {
		selected = knownFields
	}
	for _, f := range selected {
		if !known[f] {
			return nil, fmt.Errorf("fields: unknown field %q", f)
		}
		m.fields[f] = true
	}
	for k, v := range config.StaticFields {
		if !fieldName.MatchString(k) || k == "id" || known[k] {
			return nil, fmt.Errorf("staticFields: %q is not a valid GELF field name or is reserved", k)
		}
		m.static["_"+k] = v
	}
	p, err := newPrivacy(config, name, m.fields)
	if err != nil {
		return nil, err
	}
	m.privacy = p
	return m, nil
}

func (m *Middleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	r := m.capture(req)
	if r == nil {
		m.next.ServeHTTP(rw, req)
		return
	}
	w := &responseWriter{ResponseWriter: rw}
	// A panic from next is not recovered: Yaegi v1 hands a value that interpreted code panics with to
	// compiled callers as a reflect.Value, so a re-panic would no longer be http.ErrAbortHandler.
	// A panic after the client went away (the reverse proxy aborts a broken-off stream) is logged
	// on its way to Traefik; after any other panic the request state is unknown, so no message.
	completed := false
	defer func() {
		if !completed && req.Context().Err() != nil {
			r.aborted = true
			if w.status == 0 {
				w.status = 499 // nothing sent yet: nginx's "client closed request"
			}
			m.finish(r, w)
		}
	}()
	m.next.ServeHTTP(w, req)
	completed = true
	m.finish(r, w)
}

// capture copies the request values before next can change the request; nil after a panic.
func (m *Middleware) capture(req *http.Request) (r *record) {
	defer func() {
		if recover() != nil {
			atomic.AddInt64(&m.sender.panics, 1)
			r = nil
		}
	}()
	r = &record{
		m:         m,
		start:     time.Now(),
		method:    req.Method,
		path:      req.URL.Path,
		proto:     req.Proto,
		host:      req.Host,
		size:      req.ContentLength,
		requestID: req.Header.Get("X-Request-Id"),
	}
	m.privacy.capture(req, r)
	if req.TLS != nil {
		r.tls = true
		r.tlsVersion = req.TLS.Version
		r.tlsCipher = req.TLS.CipherSuite
	}
	return r
}

// finish adds the response values and hands the raw record to the sender, which masks and
// encodes it; a panic only loses the entry.
func (m *Middleware) finish(r *record, w *responseWriter) {
	defer func() {
		if recover() != nil {
			atomic.AddInt64(&m.sender.panics, 1)
		}
	}()
	r.duration = time.Since(r.start)
	r.status, r.responseSize = w.result()
	m.emit(r)
}

// responseWriter records status and size. It passes Flush and Hijack on and offers Unwrap for
// http.ResponseController, so streaming and WebSocket upgrades keep working.
type responseWriter struct {
	http.ResponseWriter
	status   int
	size     int64
	hijacked bool
}

func (w *responseWriter) WriteHeader(code int) {
	// 1xx except 101 are interim responses; the final status follows.
	if w.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.size += int64(n)
	// Yaegi v1 hands compiled callers a wrapper that only keeps Hijack, so Traefik's flushes never
	// reach Flush; like httputil.ReverseProxy, a response of unknown length is flushed on every write.
	if f, ok := w.ResponseWriter.(http.Flusher); ok && w.Header().Get("Content-Length") == "" {
		f.Flush()
	}
	return n, err
}

func (w *responseWriter) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("%T does not implement http.Hijacker", w.ResponseWriter)
	}
	conn, rw, err := h.Hijack()
	if err == nil {
		w.hijacked = true
	}
	return conn, rw, err
}

func (w *responseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// result is the logged status and size: 200 without WriteHeader, 101 and 0 after a hijack.
func (w *responseWriter) result() (int, int64) {
	switch {
	case w.hijacked:
		return http.StatusSwitchingProtocols, 0
	case w.status == 0:
		return http.StatusOK, w.size
	}
	return w.status, w.size
}
