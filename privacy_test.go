package traefik_gelf_middleware

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const rawIP = "203.0.113.7"

// saltFile writes content to a file in a temporary directory and returns its path.
func saltFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "salt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newTestPrivacy builds the privacy settings from a default configuration changed by change.
func newTestPrivacy(t *testing.T, change func(*Config)) *privacy {
	t.Helper()
	config := testConfig()
	change(config)
	p, err := newPrivacy(config, "gelf", map[string]bool{})
	if err != nil {
		t.Fatalf("newPrivacy: %v", err)
	}
	return p
}

var hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)

func TestAddress(t *testing.T) {
	salt := saltFile(t, "test-salt\n")
	for _, c := range []struct {
		mode       string
		v4, v6     int
		in, want   string // want "" = left out
		wantHashed bool
	}{
		{"mask", 24, 40, "203.0.113.7", "203.0.113.0", false},
		{"mask", 24, 40, "2001:db8:abcd:1234::1", "2001:db8:ab00::", false},
		{"mask", 24, 40, "::ffff:203.0.113.7", "203.0.113.0", false},
		{"mask", 24, 40, "203.0.113.7:4711", "203.0.113.0", false},
		{"mask", 24, 40, "[2001:db8::1]:443", "2001:db8::", false},
		{"mask", 24, 40, "[2001:db8::1]", "2001:db8::", false},
		{"mask", 24, 40, "fe80::1%eth0", "fe80::", false},
		{"mask", 24, 40, "[fe80::1%eth0]:80", "fe80::", false},
		{"mask", 24, 40, ` "203.0.113.7" `, "203.0.113.0", false},
		{"mask", 24, 40, "unknown", "", false},
		{"mask", 24, 40, "203.0.113", "", false},
		{"mask", 24, 40, "_hidden", "", false},
		{"mask", 24, 40, "", "", false},
		{"mask", 0, 0, "203.0.113.7", "0.0.0.0", false},
		{"mask", 0, 0, "2001:db8::1", "::", false},
		{"mask", 32, 128, "203.0.113.7", "203.0.113.7", false},
		{"mask", 32, 128, "2001:db8::1", "2001:db8::1", false},
		{"off", 24, 40, "203.0.113.7:4711", "203.0.113.7", false},
		{"off", 24, 40, "::ffff:203.0.113.7", "203.0.113.7", false},
		{"off", 24, 40, "garbage", "", false},
		{"drop", 24, 40, "203.0.113.7", "", false},
		{"hash", 24, 40, "203.0.113.7", "", true},
		{"hash", 24, 40, "[2001:db8::1]:443", "", true},
		{"hash", 24, 40, "garbage", "", false},
	} {
		p := newTestPrivacy(t, func(config *Config) {
			config.IPMasking = IPMaskingConfig{Mode: c.mode, IPv4PrefixLength: c.v4, IPv6PrefixLength: c.v6, HashSaltFile: salt}
		})
		got, ok := p.address(c.in)
		switch {
		case c.wantHashed:
			if !ok || !hex16.MatchString(got) {
				t.Errorf("%s %q = %q, %v; want 16 hex digits", c.mode, c.in, got, ok)
			}
		case got != c.want || ok != (c.want != ""):
			t.Errorf("%s /%d /%d %q = %q, %v; want %q", c.mode, c.v4, c.v6, c.in, got, ok, c.want)
		}
	}
}

func TestHashIsKeyedAndStable(t *testing.T) {
	hash := func(salt, in string) string {
		p := newTestPrivacy(t, func(config *Config) {
			config.IPMasking.Mode = "hash"
			config.IPMasking.HashSaltFile = saltFile(t, salt)
		})
		s, _ := p.address(in)
		return s
	}
	a := hash("salt-a", rawIP)
	if a != hash("salt-a", "::ffff:"+rawIP+"") || a != hash("salt-a\n", rawIP+":80") {
		t.Error("the same address with port, mapping or a trailing newline in the salt hashes differently")
	}
	if a == hash("salt-b", rawIP) {
		t.Error("the hash does not depend on the salt")
	}
}

func TestAddressesMasksEveryAddress(t *testing.T) {
	p := newTestPrivacy(t, func(*Config) {})
	for in, want := range map[string]string{
		"203.0.113.7, 198.51.100.9:80, garbage, [2001:db8::1]":                      "203.0.113.0, 198.51.100.0, 2001:db8::",
		`for=192.0.2.60;proto=http;by=203.0.113.43, For="[2001:db8:cafe::17]:4711"`: "192.0.2.0, 2001:db8:ca00::",
		`for=unknown, for="_hidden"`:                                                "",
		"":                                                                          "",
	} {
		if got := p.addresses(in); got != want {
			t.Errorf("addresses(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRawIPNeverSent puts one address into every place it can arrive at; the datagram at the
// GELF listener must not contain it, except with masking off, which proves the test can see a
// leak.
func TestRawIPNeverSent(t *testing.T) {
	shorten(t, time.Second, time.Minute, io.Discard)
	salt := saltFile(t, "test-salt")
	for _, mode := range []string{"mask", "hash", "drop", "off"} {
		l := listen(t)
		config := testConfig()
		config.Address = l.LocalAddr().String()
		config.UDP.ChunkSize = maxChunkSize // one datagram
		config.IPMasking.Mode = mode
		config.IPMasking.HashSaltFile = salt
		config.ClientIP.Source = "xForwardedFor"
		config.Query = QueryConfig{Mode: "redact", RedactParams: []string{"ip"}}
		config.Headers.Include = append(append([]string{"User-Agent", "Referer", "Authorization"}, ipHeaders...), "X-Forwarded-For")
		req := httptest.NewRequest(http.MethodGet, "/p?ip="+rawIP, nil)
		req.RemoteAddr = rawIP + ":4711"
		req.Header.Set("X-Forwarded-For", "[::ffff:"+rawIP+"]:1, "+rawIP)
		req.Header.Set("X-Real-Ip", rawIP)
		req.Header.Set("Forwarded", `for="`+rawIP+`:1";by=`+rawIP+`, for=`+rawIP)
		req.Header.Set("True-Client-Ip", rawIP)
		req.Header.Set("Cf-Connecting-Ip", "::ffff:"+rawIP)
		req.Header.Set("X-Client-Ip", rawIP+":80")
		req.Header.Set("Referer", "https://"+rawIP+":pw@example.org/?ip="+rawIP)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(rawIP+":pw")))
		h, err := New(context.Background(), http.NotFoundHandler(), config, "gelf")
		if err != nil {
			t.Fatal(err)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		out := [][]byte{receive(t, l, 2*time.Second)}
		msg := string(out[0])
		if strings.Contains(msg, rawIP) != (mode == "off") {
			t.Errorf("%s: contains the raw address %v: %s", mode, mode == "off", msg)
		}
		g := decode(t, out)
		switch mode {
		case "mask":
			if g["_client_ip"] != "203.0.113.0" || g["_header_x_real_ip"] != "203.0.113.0" {
				t.Errorf("mask: %v", g)
			}
		case "hash":
			if s, _ := g["_client_ip"].(string); !hex16.MatchString(s) {
				t.Errorf("hash: _client_ip = %v", g["_client_ip"])
			}
		case "drop":
			for k := range g {
				if k == "_client_ip" || k == "_forwarded_for" || (strings.HasPrefix(k, "_header_") && k != "_header_authorization") {
					t.Errorf("drop: %s is sent", k)
				}
			}
		}
	}
}

func TestQueryModes(t *testing.T) {
	for _, c := range []struct {
		mode, query, referer string // "" = field left out
	}{
		{"keep", "Token=abc&x=1&%45MAIL=a%40b&flag", "https://example.org/r?token=abc&y=2"},
		{"redact", "Token=REDACTED&x=1&%45MAIL=REDACTED&flag", "https://example.org/r?token=REDACTED&y=2"},
		{"drop", "", "https://example.org/r"},
	} {
		config := testConfig()
		config.Query.Mode = c.mode
		req := httptest.NewRequest(http.MethodGet, "/p?Token=abc&x=1&%45MAIL=a%40b&flag", nil)
		req.Header.Set("Referer", "https://user:secret@example.org/r?token=abc&y=2")
		_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
		g := decode(t, out)
		q, hasQuery := g["_request_query"]
		if (c.query == "") == hasQuery || (hasQuery && q != c.query) {
			t.Errorf("%s: _request_query = %v, want %q", c.mode, q, c.query)
		}
		if g["_referer"] != c.referer {
			t.Errorf("%s: _referer = %v, want %q", c.mode, g["_referer"], c.referer)
		}
	}
}

func TestRefererOnlyHTTPWithoutFragment(t *testing.T) {
	p := newTestPrivacy(t, func(c *Config) { c.Query.Mode = "redact" })
	for in, want := range map[string]string{
		"https://example.org/cb#access_token=geheim&state=1": "https://example.org/cb",
		"https://example.org/cb?code=geheim#frag%23ment":     "https://example.org/cb?code=REDACTED",
		"https://example.org/#":                              "https://example.org/",
		"HTTPS://Example.org/A?b=1":                          "https://Example.org/A?b=1",
		"Http://example.org":                                 "http://example.org",
		"https://user:geheim@example.org:8443/":              "https://example.org:8443/",
		"javascript:alert(document.cookie)":                  "",
		"JavaScript://example.org/%0Aalert(1)":               "",
		"data:text/html;base64,PHNjcmlwdD4=":                 "",
		"mailto:user@example.org":                            "",
		"https:user:geheim@example.org/":                     "", // opaque with @
		"https:///path?token=geheim":                         "", // empty host
		"https://:443/path":                                  "", // empty host with port
		"ftp://example.org/file":                             "",
		"//example.org/path":                                 "",
		"/relative?token=geheim":                             "",
		"https://example.org/%zz":                            "", // not readable
		"":                                                   "",
	} {
		if got := p.referer(in); got != want {
			t.Errorf("referer(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestBaseRedactListCannotBeTurnedOff also shows that query.mode keep leaves headers redacted.
func TestBaseRedactListCannotBeTurnedOff(t *testing.T) {
	for _, extra := range [][]string{nil, {}, {"x-secret"}, {"Other"}} {
		config := testConfig()
		config.Headers.Include = []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Secret", "X-Custom-Thing"}
		config.Headers.Redact = extra
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, h := range config.Headers.Include {
			req.Header.Set(h, "token=geheim")
		}
		_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
		g := decode(t, out)
		for _, k := range []string{"authorization", "proxy_authorization", "cookie", "set_cookie", "x_api_key"} {
			if g["_header_"+k] != redacted {
				t.Errorf("redact %v: _header_%s = %v", extra, k, g["_header_"+k])
			}
		}
		secret := len(extra) == 1 && extra[0] == "x-secret"
		if (g["_header_x_secret"] == redacted) != secret {
			t.Errorf("redact %v: _header_x_secret = %v", extra, g["_header_x_secret"])
		}
		if g["_header_x_custom_thing"] != "token=geheim" {
			t.Errorf("redact %v: _header_x_custom_thing = %v", extra, g["_header_x_custom_thing"])
		}
	}
}

func TestClientIPSourceFallsBackToRemoteAddr(t *testing.T) {
	for _, c := range []struct {
		source string
		depth  int
		header string // value of the source header; "-" = missing
		want   string
	}{
		{"remoteAddr", 1, "198.51.100.9", "192.0.2.0"},
		{"xForwardedFor", 1, "-", "192.0.2.0"},
		{"xForwardedFor", 1, "garbage", "192.0.2.0"},
		{"xForwardedFor", 1, "198.51.100.9, 203.0.113.7", "203.0.113.0"},
		{"xForwardedFor", 2, "198.51.100.9, 203.0.113.7", "198.51.100.0"},
		{"xForwardedFor", 3, "198.51.100.9, 203.0.113.7", "192.0.2.0"},
		{"xRealIp", 1, "-", "192.0.2.0"},
		{"xRealIp", 1, "not an address", "192.0.2.0"},
		{"xRealIp", 1, "198.51.100.9", "198.51.100.0"},
	} {
		config := testConfig()
		config.ClientIP = ClientIPConfig{Source: c.source, XFFDepth: c.depth}
		req := httptest.NewRequest(http.MethodGet, "/", nil) // RemoteAddr 192.0.2.1:1234
		if c.header != "-" {
			req.Header.Set("X-Forwarded-For", c.header)
			req.Header.Set("X-Real-Ip", c.header)
		}
		_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
		if got := decode(t, out)["_client_ip"]; got != c.want {
			t.Errorf("%s depth %d header %q: _client_ip = %v, want %s", c.source, c.depth, c.header, got, c.want)
		}
	}
}

func TestUserOnlyWithLogUser(t *testing.T) {
	for _, logUser := range []bool{false, true} {
		config := testConfig()
		config.LogUser = logUser
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("alice", "geheim")
		_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
		if strings.Contains(string(out[0]), "geheim") {
			t.Errorf("logUser %v: password sent", logUser)
		}
		user, ok := decode(t, out)["_user"]
		if ok != logUser || (ok && user != "alice") {
			t.Errorf("logUser %v: _user = %v", logUser, user)
		}
	}
}

func TestPrivacyConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	empty := saltFile(t, " \n")
	for name, change := range map[string]func(*Config){
		"unknown source":      func(c *Config) { c.ClientIP.Source = "header" },
		"xffDepth 0":          func(c *Config) { c.ClientIP.XFFDepth = 0 },
		"empty mode":          func(c *Config) { c.IPMasking.Mode = "" },
		"unknown mode":        func(c *Config) { c.IPMasking.Mode = "anonymize" },
		"ipv4 prefix 33":      func(c *Config) { c.IPMasking.IPv4PrefixLength = 33 },
		"ipv4 prefix -1":      func(c *Config) { c.IPMasking.IPv4PrefixLength = -1 },
		"ipv6 prefix 129":     func(c *Config) { c.IPMasking.IPv6PrefixLength = 129 },
		"hash without salt":   func(c *Config) { c.IPMasking.Mode = "hash" },
		"hash, salt missing":  func(c *Config) { c.IPMasking.Mode, c.IPMasking.HashSaltFile = "hash", missing },
		"hash, salt empty":    func(c *Config) { c.IPMasking.Mode, c.IPMasking.HashSaltFile = "hash", empty },
		"unknown query mode":  func(c *Config) { c.Query.Mode = "mask" },
		"header with a space": func(c *Config) { c.Headers.Include = []string{"X Y"} },
		"empty header name":   func(c *Config) { c.Headers.Include = []string{""} },
	} {
		config := testConfig()
		change(config)
		if _, err := New(context.Background(), http.NotFoundHandler(), config, "gelf"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for name, change := range map[string]func(*Config){
		"defaults":         func(*Config) {},
		"hash with salt":   func(c *Config) { c.IPMasking.Mode, c.IPMasking.HashSaltFile = "hash", saltFile(t, "s") },
		"prefixes 0":       func(c *Config) { c.IPMasking.IPv4PrefixLength, c.IPMasking.IPv6PrefixLength = 0, 0 },
		"prefixes 32, 128": func(c *Config) { c.IPMasking.IPv4PrefixLength, c.IPMasking.IPv6PrefixLength = 32, 128 },
	} {
		config := testConfig()
		change(config)
		if _, err := New(context.Background(), http.NotFoundHandler(), config, "gelf"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStartWarnings(t *testing.T) {
	old := reportOutput
	defer func() { reportOutput = old }()
	for _, c := range []struct {
		query, mode string
		want        []string
	}{
		{"keep", "mask", []string{"query.mode keep"}},
		{"keep", "off", []string{"query.mode keep", "ipMasking.mode off"}},
		{"redact", "off", []string{"ipMasking.mode off"}},
		{"drop", "mask", nil},
	} {
		var buf bytes.Buffer
		reportOutput = &buf
		config := testConfig()
		config.Query.Mode, config.IPMasking.Mode = c.query, c.mode
		if _, err := New(context.Background(), http.NotFoundHandler(), config, "gelf"); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
		if buf.Len() == 0 {
			lines = nil
		}
		if len(lines) != len(c.want) {
			t.Errorf("%s/%s: %q", c.query, c.mode, buf.String())
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(lines[i], w) || !strings.HasPrefix(lines[i], `gelf middleware "gelf": `) {
				t.Errorf("%s/%s: line %q lacks %q", c.query, c.mode, lines[i], w)
			}
		}
	}
}

// TestControlCharactersAreEscaped: control characters and null bytes from the request reach the
// message only escaped by encoding/json, so they cannot break lines or the TCP framing.
func TestControlCharactersAreEscaped(t *testing.T) {
	config := testConfig()
	config.Headers.Include = []string{"User-Agent", "X-Note"}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.RawQuery = "q=a\x00b\nc"
	req.Header["User-Agent"] = []string{"ua\r\n\x00\x1b[31m"}
	req.Header["X-Note"] = []string{"n\x00\n"}
	_, out := serve(t, config, func(http.ResponseWriter, *http.Request) {}, req)
	if bytes.ContainsAny(out[0], "\x00\n\r\x1b") {
		t.Fatalf("raw control character in %q", out[0])
	}
	var g map[string]interface{}
	if err := json.Unmarshal(out[0], &g); err != nil {
		t.Fatal(err)
	}
	if g["_request_query"] != "q=a\x00b\nc" || g["_user_agent"] != "ua\r\n\x00\x1b[31m" || g["_header_x_note"] != "n\x00\n" {
		t.Errorf("values changed: %v", g)
	}
}
