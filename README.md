# GELF Request Log for Traefik

A Traefik middleware plugin that sends one [GELF 1.1](https://go2docs.graylog.org/current/getting_in_log_data/gelf_format.html)
message per HTTP request to Graylog, over UDP or TCP (optionally with TLS). Client addresses are
masked by default before a message leaves the Traefik process.

SPDX-License-Identifier: Apache-2.0

## What it is, and what it is not

This is a **request log from the middleware's point of view**, not a replacement for the Traefik
access log. A middleware only sees what passes through it. Compared with the access log it lacks:

- `RouterName`, `ServiceName`, `ServiceURL` and the entry point name: Traefik does not pass them to
  plugins. Use `staticFields` (for example `router: web`) per middleware instance instead.
- `OriginStatus`, `OriginDuration`, `Overhead`, `RetryAttempts`: they arise outside the middleware
  chain. `_duration_ms` is measured from this middleware on, not from the entry point.
- Requests that match no router (404 from the entry point), failed TLS handshakes, and requests
  that a middleware placed before this one answers itself.

Put the plugin first in the chain, best as an entry point middleware
(`entryPoints.{name}.http.middlewares`), so it covers every router of that entry point and logs the
status the client actually receives.

If you need the complete access log, use Traefik's access log in JSON format and ship it with a log
shipper such as Fluent Bit (which has a GELF output), Vector or Grafana Alloy. That route needs no
plugin, but IP masking then has to happen in the shipper.

## Requirements

- **Traefik v3.8.** CI tests against v3.8.2. Earlier versions are not supported.
- **Yaegi v1**, Traefik's default plugin runtime. The plugin is written for the Go 1.22 language
  level that Yaegi v1 implements and uses only the standard library.
- **Yaegi v2** (`experimental.defaultRuntimeVersion: v2`, opt-in since Traefik 3.8): the same load
  test runs against v2 in CI and currently passes, but that job is allowed to fail, so v2 is
  tested but not guaranteed.
- A Graylog GELF UDP or GELF TCP input.

## Installation

### From the plugin catalog

Static configuration (`traefik.yml`):

```yaml
experimental:
  plugins:
    gelf:
      moduleName: github.com/zeug-it/traefik-gelf-middleware
      version: v0.1.0 # use the latest release tag
```

Command line: `--experimental.plugins.gelf.moduleName=github.com/zeug-it/traefik-gelf-middleware`
and `--experimental.plugins.gelf.version=v0.1.0`.

### Local mode

Without access to the plugin catalog, copy the plugin source (the `*.go` files without
`*_test.go`, `go.mod` and `.traefik.yml`) to
`./plugins-local/src/github.com/zeug-it/traefik-gelf-middleware/`, relative to Traefik's working
directory, and declare it in the static configuration:

```yaml
experimental:
  localPlugins:
    gelf:
      moduleName: github.com/zeug-it/traefik-gelf-middleware
```

Traefik loads plugins only at start.

## Configuration

### Example (file provider)

```yaml
# Static configuration: the middleware on every router of the entry point.
entryPoints:
  websecure:
    address: ":443"
    http:
      middlewares:
        - gelf@file
```

```yaml
# Dynamic configuration
http:
  middlewares:
    gelf:
      plugin:
        gelf:
          address: graylog.example.org:12201
          protocol: tcp
          tls:
            enabled: true
            caFile: /etc/traefik/graylog-ca.pem
          staticFields:
            environment: production
          ipMasking:
            mode: mask
          query:
            mode: redact
```

### Example (Docker labels)

```yaml
services:
  app:
    labels:
      - traefik.http.routers.app.middlewares=gelf
      - traefik.http.middlewares.gelf.plugin.gelf.address=graylog:12201
      - traefik.http.middlewares.gelf.plugin.gelf.protocol=udp
      - traefik.http.middlewares.gelf.plugin.gelf.staticFields.router=app
      - traefik.http.middlewares.gelf.plugin.gelf.query.mode=redact
      - traefik.http.middlewares.gelf.plugin.gelf.headers.include=User-Agent,Referer,X-Request-Id
```

The segment after `plugin.` is the plugin name from the static configuration (`gelf` above). Lists
are comma-separated in labels; numbers and booleans may be given as strings.

### Reference

Durations are Go duration strings such as `2s` or `500ms`. A list you set replaces the default list.
An invalid value makes Traefik reject the middleware, so a typo cannot silently turn masking off.

<!-- config-table: checked against Config by readme_test.go -->
| Key | Type | Default | Meaning |
|---|---|---|---|
| `address` | string | required | `host:port` of the Graylog input. The name is resolved again on every TCP connection attempt and whenever a UDP write fails. |
| `protocol` | `udp` \| `tcp` | `udp` | Transport. |
| `tls.enabled` | bool | `false` | TLS for `tcp`; with `udp` it is a configuration error. TLS 1.2 or later; client certificates (mTLS) are not supported. |
| `tls.caFile` | string | empty (system roots) | PEM file with the CA certificates that verify the server. |
| `tls.serverName` | string | host of `address` | Name the server certificate is verified against (and SNI). |
| `tls.insecureSkipVerify` | bool | `false` | Skips certificate verification. For tests only; warns on stderr at start. |
| `connectTimeout` | duration | `2s` | TCP: limit for connecting, including the TLS handshake. |
| `writeTimeout` | duration | `2s` | TCP: limit for writing one message. |
| `reconnectBackoffMax` | duration | `30s` | TCP: upper limit of the wait between connection attempts (starts at 1s, doubles). |
| `queueSize` | int | `1000` | Messages buffered per sender. When full, new messages are dropped. |
| `udp.chunkSize` | int | `1420` | UDP: largest datagram in bytes, including the 12-byte chunk header; 13 to 8192. Ignored with `tcp`. |
| `udp.compression` | `none` \| `gzip` | `none` | UDP: compress before chunking. Ignored with `tcp` (TCP messages are never compressed). |
| `maxMessageBytes` | int | `65536` | Largest GELF message (JSON bytes). Above it, header fields are cut first, then the query, then the path; a message that still does not fit is dropped. |
| `maxFieldBytes` | int | `2048` | Largest string field in bytes; longer values are cut at a UTF-8 boundary. |
| `host` | string | hostname of the Traefik host or container | GELF `host` (shown as `source` in Graylog). |
| `staticFields` | map | empty | Fixed additional fields per middleware instance, for example `router`, `service`, `environment`. Names must match `^[\w\.\-]*$` and must not be `id` or a name from the field list below. |
| `fields` | list | all fields of the field list | Additional fields to send (names without the leading `_`); see [GELF fields](#gelf-fields). |
| `headers.include` | list | `User-Agent, Referer` | Request headers to log. |
| `headers.redact` | list | empty | Headers whose value is replaced by `REDACTED`, in addition to the fixed list (see [Privacy](#privacy)). |
| `clientIP.source` | `remoteAddr` \| `xForwardedFor` \| `xRealIp` | `remoteAddr` | Where the client address comes from. If the chosen header is missing or holds no address, `remoteAddr` is used. |
| `clientIP.xffDepth` | int | `1` | With `xForwardedFor`: position in `X-Forwarded-For`, counted from the right (1 = last entry). |
| `ipMasking.mode` | `off` \| `mask` \| `hash` \| `drop` | `mask` | What is left of every client address; see [Privacy](#privacy). `off` warns on stderr at start. |
| `ipMasking.ipv4PrefixLength` | int | `24` | `mask`: IPv4 bits kept (0 to 32). |
| `ipMasking.ipv6PrefixLength` | int | `40` | `mask`: IPv6 bits kept (0 to 128). |
| `ipMasking.hashSaltFile` | string | empty | `hash`: file with the secret salt (required with `hash`; surrounding whitespace is ignored, must not be empty). |
| `query.mode` | `keep` \| `redact` \| `drop` | `keep` | Query string of the request and of the referer. `keep` warns on stderr at start; see [Privacy](#privacy). |
| `query.redactParams` | list | `token, access_token, code, password, email, key, signature` | `redact`: parameters whose values are replaced by `REDACTED` (names compared without case). |
| `logUser` | bool | `false` | Log the Basic Auth user name as `_user`. |

Use `traefik.http.middlewares.{name}.plugin.gelf.{key}` for labels; nested keys use dots
(`ipMasking.mode`).

## GELF fields

Every message carries `version` (`1.1`), `host`, `short_message` (`{method} {path} {status}`,
without query, host or client address), `timestamp` (request start, seconds with milliseconds) and
`level` (3 for status 500 and above, 4 for 400 and above, otherwise 6). `full_message` is not sent.

Additional fields; Graylog shows them without the leading underscore. Empty strings are left out.

<!-- field-table: checked against knownFields by readme_test.go -->
| Field | Type | Content |
|---|---|---|
| `_request_method` | string | HTTP method |
| `_request_path` | string | URL path, without query |
| `_request_query` | string | raw query string after `query.mode` |
| `_request_protocol` | string | for example `HTTP/1.1` |
| `_request_scheme` | string | `https` if the request came over TLS, otherwise `http` |
| `_request_host` | string | `Host` header without port |
| `_request_size` | number | request `Content-Length`; left out when unknown |
| `_status` | number | response status; 200 if the handler never set one, 101 after a WebSocket upgrade |
| `_response_size` | number | response body bytes written; 0 after an upgrade |
| `_duration_ms` | number | time spent in the rest of the chain, in milliseconds (microsecond resolution) |
| `_client_ip` | string | client address after `clientIP.*` and `ipMasking.*` |
| `_forwarded_for` | string | every address of `X-Forwarded-For`, each masked; left out with `drop` |
| `_user_agent` | string | `User-Agent` header, if in `headers.include` |
| `_referer` | string | `Referer` header, if in `headers.include`; see [Privacy](#privacy) |
| `_user` | string | Basic Auth user name, only with `logUser: true` |
| `_tls_version` | string | for example `TLS 1.3`, only over TLS |
| `_tls_cipher` | string | cipher suite name, only over TLS |
| `_request_id` | string | `X-Request-Id` header |
| `_middleware` | string | name of the middleware instance, for example `gelf@file` |
| `_aborted` | number | `1` if the client went away and the request ended in a panic (see [Operation and limits](#operation-and-limits)); otherwise left out |

Further headers from `headers.include` become `_header_{name}`, the name in lower case with `-`
replaced by `_` (`X-Request-Source` becomes `_header_x_request_source`). They are always sent when
listed in `headers.include`, regardless of `fields`. Multiple values of one header are joined
with `, `. Fields from `staticFields` are sent as `_{name}`.

## Graylog setup

Create a **GELF UDP** or **GELF TCP** input (System, Inputs); the usual port is 12201. Point
`address` and `protocol` at it.

- GELF TCP: the plugin ends each message with a null byte. Graylog's GELF TCP input always splits
  at null bytes, whatever its "Null frame delimiter" option says (`GELFTCPInput` in
  graylog2-server 7.2.3), so the defaults work. The integration test creates the input with that
  option off.
- For TLS, enable TLS on the GELF TCP input and give the plugin the CA in `tls.caFile` unless the
  server certificate chains to a system root.
- GELF UDP: messages larger than `udp.chunkSize` are sent as GELF chunks (at most 128 per message).
  Keep `udp.chunkSize` plus IP and UDP headers below the path MTU; the default 1420 fits a
  1500-byte MTU.
- UDP and TCP without TLS are unencrypted. Use them only on a trusted network.

Tested with Graylog 7.2.3 (see [Development](#development)).

## Privacy

The plugin applies all masking and redaction before a message is encoded; raw values never leave
the Traefik process. The defaults are a starting point, not legal advice: what you may log, for how
long and who may read it is the operator's decision and responsibility.

### Client addresses

One function converts every address the plugin logs: `_client_ip`, each address in
`_forwarded_for`, and the headers `X-Forwarded-For`, `X-Real-Ip`, `Forwarded` (only its `for=`
addresses), `True-Client-Ip`, `CF-Connecting-Ip` and `X-Client-Ip` when you list them in
`headers.include`. Ports, brackets and zones are removed, IPv4-mapped IPv6 addresses are treated as
IPv4, and values that are not addresses are never sent.

| `ipMasking.mode` | Result |
|---|---|
| `mask` (default) | Address cut to its prefix: IPv4 `/24` (`203.0.113.7` becomes `203.0.113.0`), IPv6 `/40`. Masked addresses can still be personal data. |
| `hash` | First 16 hex digits of HMAC-SHA-256 over the address with the salt from `hashSaltFile`. This is **pseudonymisation, not anonymisation**: whoever knows the salt can test all IPv4 addresses. Keep the salt file secret; rotating it is up to you. |
| `drop` | No address fields at all. |
| `off` | Full addresses. Needs a legal basis; warns on stderr at start. |

`X-Forwarded-For` and `X-Real-Ip` are only trustworthy if Traefik's entry point sets
`forwardedHeaders.trustedIPs`; otherwise keep `clientIP.source: remoteAddr`.

### Query strings

**`query.mode` defaults to `keep`: query strings are sent in full.** They often carry access
tokens, OAuth authorization codes, password reset links and e-mail addresses, which then end up in
Graylog. With `keep`, restrict who can read the stream in Graylog and limit its retention. Prefer
`redact` (replaces the values of `query.redactParams`) or `drop`. The plugin writes a warning to
stderr at start while `keep` is set.

### Headers, referer, path

- `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key` are always
  replaced by `REDACTED` when listed in `headers.include`. `headers.redact` adds to this list; it
  cannot remove from it.
- The referer is sent only if it is an `http` or `https` URL with a host. User info and fragment are
  removed, and its query follows `query.mode`. A referer whose host is an IP address is **not**
  masked.
- The path can contain identifiers (for example `/users/123`). There is no path rule in this
  version.
- Use `fields` to send only the fields you need; leaving out `user_agent` or `forwarded_for`
  switches them off.
- Messages on stderr (start warnings, loss reports) never contain request data.

## Operation and limits

- **Never blocks a request.** The request path only copies the request values and hands them to a
  queue without waiting. Masking, encoding and sending run in a background goroutine.
- **Fail-open.** A full queue, a send error or a panic inside the plugin never changes the response;
  at most the log entry is lost. A panic from a later handler is passed on unchanged.
- **Shared sender.** All middleware instances with the same transport settings share one sender
  (queue and connection), also across configuration reloads. A sender's goroutine stops and closes
  its connection after five idle minutes and starts again with the next message; its small entry
  (settings and empty queue) stays in memory for the life of the process.
- **Losses are counted.** When the queue is full, the new message is dropped. Dropped messages (full
  queue, send errors, too large) and panics are reported on stderr at most once a minute per
  sender, as `gelf {protocol} {address}: dropped since start: ...`.
- **UDP** loses messages silently if Graylog is down or the network drops datagrams.
- **TCP:** a failed connection attempt or write drops the message and waits (1s, doubling up to
  `reconnectBackoffMax`) before the next attempt; meanwhile the queue fills and drops. When Graylog
  closes the connection, the next write usually still succeeds, so **at least one message is lost
  without an error** before the sender notices and reconnects.
- **TLS** verifies the server against the system roots or `tls.caFile`. The CA file is read whenever
  Traefik builds the middleware; changed content gets a new sender, and the old one closes its
  connection once idle.
- **Streaming responses:** responses without `Content-Length` are flushed after every write. Under
  Yaegi v1, Traefik's own flush calls do not reach the plugin's response writer, so without this
  server-sent events and similar streams would stall.
- **Aborted requests:** when the client goes away during a stream, Traefik ends the request with a
  panic (`http.ErrAbortHandler`). The middleware sends the message first, with status, size and
  duration up to the abort and `_aborted` set to `1`, and passes the panic on unchanged. The status
  is the one already sent (for example 200 for an event stream); if none was sent yet, it is 499
  (client closed request, as in nginx) with level 4. Other panics of the next handler produce no
  message.
- For gap-free logs, use the access log with a log shipper (see above).

## Development

The plugin is a single Go package without dependencies.

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

Container tests (need a container engine; image pins are in `test/images.env`):

- `sh test/yaegi/run.sh v1` (or `v2`): Traefik v3.8 loads the plugin in local mode and the test
  checks a plain request, a WebSocket upgrade, a server-sent event stream, UDP (chunked, gzip),
  TCP, TLS, reconnection, masking, and that instances and reloads share one sender.
  `ENGINE=container` uses Apple's `container` CLI instead of `docker`.
- `sh test/integration/run.sh`: Graylog 7.2.3 with MongoDB and OpenSearch (about 2.5 GB of memory)
  receives messages over GELF UDP and GELF TCP; checked through the search API. Needs
  `docker compose` (or `DOCKER_HOST` pointing at a compatible daemon).

CI runs all of these; the Graylog test runs when code or tests change.

## Contributing

Bug reports and suggestions are welcome as GitHub issues. Changes keep the plugin free of
dependencies and compatible with Yaegi v1 (Go 1.22) and come with tests. User-visible changes are
noted in [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
