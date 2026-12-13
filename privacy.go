package traefik_gelf_middleware

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

// ClientIPConfig selects where the client address comes from.
type ClientIPConfig struct {
	Source   string `json:"source,omitempty"`
	XFFDepth int    `json:"xffDepth,omitempty"`
}

// IPMaskingConfig decides what is left of an address: off, mask, hash or drop.
type IPMaskingConfig struct {
	Mode             string `json:"mode,omitempty"`
	IPv4PrefixLength int    `json:"ipv4PrefixLength,omitempty"`
	IPv6PrefixLength int    `json:"ipv6PrefixLength,omitempty"`
	HashSaltFile     string `json:"hashSaltFile,omitempty"`
}

// QueryConfig decides what is left of the query string and of the referer's query.
type QueryConfig struct {
	Mode         string   `json:"mode,omitempty"`
	RedactParams []string `json:"redactParams,omitempty"`
}

// redactedHeaders are always redacted; headers.redact can only add to them.
var redactedHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key"}

// ipHeaders carry client addresses; they are only logged masked, never as they arrived.
var ipHeaders = []string{"X-Forwarded-For", "X-Real-Ip", "Forwarded", "True-Client-Ip", "Cf-Connecting-Ip", "X-Client-Ip"}

// redacted replaces a value that must not be logged.
const redacted = "REDACTED"

// privacy holds the settings that decide which raw request values reach a message.
type privacy struct {
	source       string
	xffDepth     int
	mode         string
	ipv4Bits     int
	ipv6Bits     int
	salt         []byte
	queryMode    string
	redactParams map[string]bool
	logUser      bool
	headers      []header
}

// header is one entry of headers.include.
type header struct {
	name   string // canonical header name
	field  string // GELF field name without the leading underscore
	redact bool
	ip     bool
}

// newPrivacy checks the privacy settings and marks the header fields as sent in fields.
// It writes the start warnings, once per instance.
func newPrivacy(config *Config, name string, fields map[string]bool) (*privacy, error) {
	p := &privacy{
		source:       config.ClientIP.Source,
		xffDepth:     config.ClientIP.XFFDepth,
		mode:         config.IPMasking.Mode,
		ipv4Bits:     config.IPMasking.IPv4PrefixLength,
		ipv6Bits:     config.IPMasking.IPv6PrefixLength,
		queryMode:    config.Query.Mode,
		redactParams: map[string]bool{},
		logUser:      config.LogUser,
	}
	switch p.source {
	case "remoteAddr", "xForwardedFor", "xRealIp":
	default:
		return nil, fmt.Errorf("clientIP.source: %q is not remoteAddr, xForwardedFor or xRealIp", p.source)
	}
	if p.xffDepth < 1 {
		return nil, fmt.Errorf("clientIP.xffDepth: %d is not positive", p.xffDepth)
	}
	switch p.mode {
	case "off", "mask", "drop":
	case "hash":
		if config.IPMasking.HashSaltFile == "" {
			return nil, fmt.Errorf("ipMasking.hashSaltFile is required with mode hash")
		}
		salt, err := os.ReadFile(config.IPMasking.HashSaltFile)
		if err != nil {
			return nil, fmt.Errorf("ipMasking.hashSaltFile: %w", err)
		}
		if p.salt = bytes.TrimSpace(salt); len(p.salt) == 0 {
			return nil, fmt.Errorf("ipMasking.hashSaltFile: %s is empty", config.IPMasking.HashSaltFile)
		}
	default:
		return nil, fmt.Errorf("ipMasking.mode: %q is not off, mask, hash or drop", p.mode)
	}
	if p.ipv4Bits < 0 || p.ipv4Bits > 32 || p.ipv6Bits < 0 || p.ipv6Bits > 128 {
		return nil, fmt.Errorf("ipMasking: prefix lengths must be 0 to 32 (IPv4) and 0 to 128 (IPv6)")
	}
	switch p.queryMode {
	case "keep", "redact", "drop":
	default:
		return nil, fmt.Errorf("query.mode: %q is not keep, redact or drop", p.queryMode)
	}
	for _, q := range config.Query.RedactParams {
		p.redactParams[strings.ToLower(q)] = true
	}

	redact := map[string]bool{}
	for _, h := range append(append([]string{}, redactedHeaders...), config.Headers.Redact...) {
		redact[http.CanonicalHeaderKey(h)] = true
	}
	isIP := map[string]bool{}
	for _, h := range ipHeaders {
		isIP[http.CanonicalHeaderKey(h)] = true
	}
	seen := map[string]bool{}
	for _, h := range config.Headers.Include {
		h = http.CanonicalHeaderKey(h)
		if seen[h] {
			continue
		}
		seen[h] = true
		field := "header_" + strings.ReplaceAll(strings.ToLower(h), "-", "_")
		switch h {
		case "User-Agent":
			field = "user_agent"
		case "Referer":
			field = "referer"
		default:
			if h == "" || !fieldName.MatchString(field) {
				return nil, fmt.Errorf("headers.include: %q is not a valid header name", h)
			}
			fields[field] = true
		}
		p.headers = append(p.headers, header{name: h, field: field, redact: redact[h], ip: isIP[h]})
	}

	if p.queryMode == "keep" {
		warn(name, "query.mode keep sends query strings and referer queries unredacted")
	}
	if p.mode == "off" {
		warn(name, "ipMasking.mode off sends client addresses unmasked")
	}
	return p, nil
}

// warn writes one start warning; it never contains request data.
func warn(name, text string) {
	_, _ = fmt.Fprintf(reportOutput, "gelf middleware %q: %s\n", name, text)
}

// capture copies the raw values the privacy settings work on.
func (p *privacy) capture(req *http.Request, r *record) {
	r.remoteAddr = req.RemoteAddr
	r.forwardedFor = strings.Join(req.Header.Values("X-Forwarded-For"), ",")
	r.realIP = req.Header.Get("X-Real-Ip")
	r.query = req.URL.RawQuery
	if p.logUser {
		r.user, _, _ = req.BasicAuth()
	}
	r.headers = make([]string, len(p.headers))
	for i, h := range p.headers {
		r.headers[i] = strings.Join(req.Header.Values(h.name), ", ")
	}
}

// apply replaces the raw values of r, a copy of the captured record, with what may be logged.
func (p *privacy) apply(r *record) {
	r.clientIP = p.clientIP(r)
	r.forwardedFor = p.addresses(r.forwardedFor)
	r.remoteAddr, r.realIP = "", ""
	r.query = p.query(r.query)
	headers := make([]string, len(r.headers))
	for i, h := range p.headers {
		v := r.headers[i]
		switch {
		case v == "":
		case h.redact:
			v = redacted
		case h.ip:
			v = p.addresses(v)
		case h.field == "referer":
			v = p.referer(v)
		}
		headers[i] = v
	}
	r.headers = headers
}

// clientIP picks the address from clientIP.source, falling back to RemoteAddr when the chosen
// header is missing or not an address.
func (p *privacy) clientIP(r *record) string {
	candidate := ""
	switch p.source {
	case "xForwardedFor":
		list := strings.Split(r.forwardedFor, ",")
		if i := len(list) - p.xffDepth; r.forwardedFor != "" && i >= 0 {
			candidate = list[i]
		}
	case "xRealIp":
		candidate = r.realIP
	}
	if _, ok := parseAddr(candidate); !ok {
		candidate = r.remoteAddr
	}
	s, _ := p.address(candidate)
	return s
}

// addresses masks every address in a comma-separated header value. For Forwarded it keeps only
// the for= addresses; anything that is not an address is left out.
func (p *privacy) addresses(v string) string {
	var out []string
	for _, element := range strings.Split(v, ",") {
		candidate := element
		if strings.Contains(element, "=") {
			candidate = ""
			for _, pair := range strings.Split(element, ";") {
				if k, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && strings.EqualFold(k, "for") {
					candidate = value
				}
			}
		}
		if s, ok := p.address(candidate); ok {
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

// address is the only conversion of an address into a logged value: off keeps it, mask cuts it
// to the prefix, hash replaces it with a keyed hash, drop removes it. A value that is not an
// address is never logged.
func (p *privacy) address(s string) (string, bool) {
	a, ok := parseAddr(s)
	if !ok || p.mode == "drop" {
		return "", false
	}
	switch p.mode {
	case "mask":
		bits := p.ipv6Bits
		if a.Is4() {
			bits = p.ipv4Bits
		}
		prefix, err := a.Prefix(bits)
		if err != nil {
			return "", false
		}
		return prefix.Addr().String(), true
	case "hash":
		mac := hmac.New(sha256.New, p.salt)
		mac.Write(a.AsSlice())
		return hex.EncodeToString(mac.Sum(nil))[:16], true
	}
	return a.String(), true
}

// parseAddr reads an address with or without port, brackets, quotes or zone; IPv4-mapped IPv6
// becomes IPv4.
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.WithZone("").Unmap(), true
}

// query applies query.mode: keep, drop, or redact the values of the parameters in redactParams
// (names compared without case); the names stay.
func (p *privacy) query(raw string) string {
	switch p.queryMode {
	case "keep":
		return raw
	case "drop":
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		name, _, ok := strings.Cut(part, "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			decoded = name
		}
		if ok && p.redactParams[strings.ToLower(decoded)] {
			parts[i] = name + "=" + redacted
		}
	}
	return strings.Join(parts, "&")
}

// referer treats the referer's query like the request query and removes user info and fragment
// (OAuth implicit flow tokens). Only an http or https URL with a host is sent; anything else
// (opaque URLs such as mailto:, data: or javascript:, relative or unreadable values) is left out.
func (p *privacy) referer(v string) string {
	u, err := url.Parse(v)
	// url.Parse lowercases the scheme.
	if err != nil || u.Opaque != "" || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.User = nil
	u.Fragment, u.RawFragment = "", ""
	u.RawQuery = p.query(u.RawQuery)
	if u.RawQuery == "" {
		u.ForceQuery = false
	}
	return u.String()
}

// render applies the privacy settings of the record's middleware to a copy of the raw record and
// encodes the message; the raw values never reach it. It runs in the sender goroutine; nil if
// the message stays over maxMessageBytes.
func render(raw *record) []byte {
	r := *raw
	raw.m.privacy.apply(&r)
	return raw.m.encode(&r)
}
