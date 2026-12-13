# Changelog

All notable changes to this plugin are listed here, newest version first.

## 0.1.0 - 2026-12-13

First release. A Traefik 3.8 middleware plugin that sends one GELF 1.1 message per HTTP request
to Graylog.

- **Transports:** GELF over UDP (chunking, optional gzip) and over TCP (null-byte framing,
  reconnect with backoff, optional TLS 1.2+ with server verification and a custom CA file).
  One shared sender per target, so routers and config reloads do not multiply connections.
- **Never in the request path:** messages go through a bounded queue; when it is full the new
  message is dropped and counted. Send errors and panics inside the plugin never change the
  response. Losses are reported on stderr at most once a minute, without request data.
- **Privacy:** client IP masking is on by default (`mask`: IPv4 /24, IPv6 /40; also `hash` with a
  salt file, `drop` and `off`). It covers `X-Forwarded-For`, `X-Real-Ip`, `Forwarded` and the other
  client address headers. Query string handling (`keep`, `redact`, `drop`), a fixed redaction list
  for sensitive headers, referer clean-up and an optional field list.
- **Fields:** method, path, query, protocol, scheme, host, request and response size, status,
  duration, TLS version and cipher, request id, user agent, referer, middleware name and static
  fields. Aborted requests (client left during a stream) are logged with `_aborted` and status 499
  when nothing had been sent yet.
- **Yaegi:** tested with Yaegi v1 (Traefik default) and v2, including WebSocket upgrades and event
  streams. Responses without a content length are flushed after every write, because Yaegi v1
  does not pass `Flush` through to Traefik.
- **Notes:** `staticFields.aborted` is rejected (reserved name). The query string default is `keep`;
  see the README for what that means for Graylog access rights.
