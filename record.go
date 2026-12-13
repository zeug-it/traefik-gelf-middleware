package traefik_gelf_middleware

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"strconv"
	"time"
	"unicode/utf8"
)

// record holds the raw values of one request: copied before next runs, completed after it, and
// rendered in the sender goroutine. It never leaves the process unrendered.
type record struct {
	// m is the middleware instance whose settings render applies; instances share senders.
	m         *Middleware
	start     time.Time
	method    string
	path      string
	proto     string
	host      string
	size      int64
	requestID string
	query     string
	// Address sources, raw until privacy.apply has run on a copy.
	remoteAddr   string
	forwardedFor string
	realIP       string
	clientIP     string
	user         string
	// headers holds the values of headers.include in the order of privacy.headers.
	headers    []string
	tls        bool
	tlsVersion uint16
	tlsCipher  uint16

	status       int
	responseSize int64
	duration     time.Duration
	// aborted marks a request whose client went away while next panicked.
	aborted bool
}

// encode builds the GELF 1.1 message from a record that privacy.apply has prepared. Over
// maxMessageBytes it shortens the header fields, then the query, then the path; nil if that is
// not enough.
func (m *Middleware) encode(r *record) []byte {
	cut := make([]*string, 0, len(r.headers)+2)
	for i := range r.headers {
		cut = append(cut, &r.headers[i])
	}
	cut = append(cut, &r.query, &r.path)
	for _, s := range cut {
		*s = truncate(*s, m.maxFieldBytes)
	}
	for {
		b, err := json.Marshal(m.message(r))
		if err != nil {
			return nil
		}
		over := len(b) - m.maxMessageBytes
		if over <= 0 {
			return b
		}
		i := 0
		for i < len(cut) && *cut[i] == "" {
			i++
		}
		if i == len(cut) {
			return nil
		}
		*cut[i] = truncate(*cut[i], len(*cut[i])-over)
	}
}

// message maps the record to GELF fields; every string is cut to maxFieldBytes.
func (m *Middleware) message(r *record) map[string]interface{} {
	level := 6
	switch {
	case r.status >= 500:
		level = 3
	case r.status >= 400:
		level = 4
	}
	g := map[string]interface{}{
		"version":       "1.1",
		"host":          m.host,
		"short_message": r.method + " " + r.path + " " + strconv.Itoa(r.status),
		"timestamp":     float64(r.start.UnixMilli()) / 1000,
		"level":         level,
	}
	add := func(field string, value interface{}) {
		if m.fields[field] {
			g["_"+field] = value
		}
	}
	addString := func(field, value string) {
		if value != "" {
			add(field, value)
		}
	}
	addString("request_method", r.method)
	addString("request_path", r.path)
	addString("request_query", r.query)
	addString("request_protocol", r.proto)
	scheme := "http"
	if r.tls {
		scheme = "https"
		addString("tls_version", tls.VersionName(r.tlsVersion))
		addString("tls_cipher", tls.CipherSuiteName(r.tlsCipher))
	}
	add("request_scheme", scheme)
	host := r.host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addString("request_host", host)
	if r.size >= 0 {
		add("request_size", r.size)
	}
	add("status", r.status)
	add("response_size", r.responseSize)
	add("duration_ms", float64(r.duration.Microseconds())/1000)
	addString("client_ip", r.clientIP)
	addString("forwarded_for", r.forwardedFor)
	addString("user", r.user)
	for i, h := range m.privacy.headers {
		addString(h.field, r.headers[i])
	}
	addString("request_id", r.requestID)
	addString("middleware", m.name)
	if r.aborted {
		// GELF values are strings or numbers, so 1 instead of true.
		add("aborted", 1)
	}
	for k, v := range m.static {
		g[k] = v
	}
	for k, v := range g {
		if s, ok := v.(string); ok {
			g[k] = truncate(s, m.maxFieldBytes)
		}
	}
	return g
}

// truncate cuts s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
