#!/bin/sh
# Yaegi load test: Traefik in local plugin mode loads this plugin and routes requests through it:
# a plain request and a WebSocket upgrade to whoami, and an event stream that only arrives if the
# middleware passes the flush on (sse/main.go). A UDP listener (gelf/main.go) receives the GELF
# messages; two routers and a configuration reload must share one sender socket, and a client
# address sent in every header must not arrive unmasked (mask and hash mode). The listener also
# takes GELF over TCP and TLS; the TCP sender must reconnect after the listener restarts.
#
#   test/yaegi/run.sh v1|v2           v1 = Traefik's default runtime, v2 = experimental.defaultRuntimeVersion
#
# ENGINE selects the container CLI: docker (default, CI) or container (Apple container, local).
# build.sh bakes the plugin and the configuration into a throwaway image.
set -eu
runtime=${1:?usage: $0 v1|v2}
case $runtime in v1 | v2) ;; *) echo "usage: $0 v1|v2" >&2; exit 2 ;; esac
engine=${ENGINE:-docker}
module=github.com/zeug-it/traefik-gelf-middleware
here=$(cd "$(dirname "$0")" && pwd)
. "$here/../images.env"
id="yaegi-$runtime-${CI_JOB_ID:-$$}"
work=$(mktemp -d)

cleanup() {
  "$engine" rm -f "$id-traefik" "$id-whoami" > /dev/null 2>&1 || true
  "$engine" image rm "$id" > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

"$engine" run -d --name "$id-whoami" "$WHOAMI_IMAGE" > /dev/null
case $engine in
  docker) backend=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id-whoami") ;;
  # Apple container prints JSON with "address":"192.168.64.x/24" (or "ipv4Address" in newer releases)
  *) backend=$("$engine" inspect "$id-whoami" | grep -oE '"(ipv4A|a)ddress" *: *"[0-9.]+' | head -n 1 | grep -oE '[0-9.]+$') ;;
esac
[ -n "$backend" ] || { echo "yaegi $runtime: no address for the whoami container" >&2; exit 1; }

sed "s|@BACKEND@|$backend|" "$here/dynamic.yml" > "$work/dynamic.yml"
sh "$here/build.sh" "$id" "$work/dynamic.yml"
# trustedIPs keeps the X-Forwarded-For and X-Real-Ip headers of the masking check below.
set -- --entryPoints.web.address=:8080 --entryPoints.web.forwardedHeaders.trustedIPs=127.0.0.1/32 \
  --providers.file.filename=/etc/traefik/dynamic.yml \
  --experimental.localPlugins.gelf.moduleName="$module" --log.level=DEBUG --log.noColor=true
[ "$runtime" = v2 ] && set -- "$@" --experimental.defaultRuntimeVersion=v2
# The entrypoint runs a command that is not a Traefik subcommand as a shell command. Traefik waits
# for the CA file of the listener: gelf-tls reads it when Traefik builds the middleware.
"$engine" run -d --name "$id-traefik" "$id" \
  sh -c '/sse & /gelf & while [ ! -s /tmp/gelf-ca.pem ]; do sleep 1; done; exec traefik "$@"' sh "$@" > /dev/null

# Traefik reads the file provider asynchronously; poll until the router answers or 60 s pass.
i=0 body=''
while [ $i -lt 60 ]; do
  if body=$("$engine" exec "$id-traefik" wget -q -O - http://127.0.0.1:8080/ 2> /dev/null); then break; fi
  body='' i=$((i + 1)); sleep 1
done
logs=$("$engine" logs "$id-traefik" 2>&1 || true)
if printf '%s\n' "$logs" | grep -iE 'plugins are disabled|error.*plugin|plugin.*error' > /dev/null; then
  printf '%s\n' "$logs" | grep -iE 'plugin' >&2
  echo "yaegi $runtime: Traefik reported a plugin error" >&2; exit 1
fi
fail() { printf '%s\n' "$logs" | tail -n 40 >&2; echo "yaegi $runtime: $*" >&2; exit 1; }
case $body in
  *"Hostname:"*) echo "yaegi $runtime: plugin loaded, request reached whoami with 200" ;;
  *) fail "no 200 from whoami through the middleware" ;;
esac

# WebSocket: the upgrade needs Hijack through the middleware; whoami's /echo returns the masked
# text frame "yaegi-ws" (mask 0) unmasked. The frame follows the upgrade a second later: bytes sent
# together with the request did not reach the backend in a trial.
ws=$("$engine" exec "$id-traefik" sh -c '{ printf "GET /echo HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"; sleep 1; printf "\201\210\0\0\0\0yaegi-ws"; sleep 2; } | timeout 5 nc 127.0.0.1 8080' 2>&1 || true) # gitleaks:allow (RFC 6455 sample key)
case $ws in
  *"101 Switching Protocols"*yaegi-ws*) echo "yaegi $runtime: websocket upgraded and echoed through the middleware" ;;
  *) printf '%s\n' "$ws" >&2; fail "websocket upgrade or echo failed through the middleware" ;;
esac

# Event stream: the backend flushes one event and holds the response; it must arrive before the end.
# nc, not wget: wget buffers its output and loses it when the timeout ends it.
sse=$("$engine" exec "$id-traefik" sh -c '{ printf "GET /sse HTTP/1.1\r\nHost: x\r\n\r\n"; sleep 3; } | timeout 5 nc 127.0.0.1 8080' 2>&1 || true)
case $sse in
  *"data: flushed"*) echo "yaegi $runtime: event stream flushed through the middleware" ;;
  *) printf '%s\n' "$sse" >&2; fail "flushed event did not arrive through the middleware" ;;
esac

# GELF: requests through two routers, each with its own instance of the middleware gelf, arrive
# at the listener from one socket (one source port). /big goes through gelf-big (chunkSize 100,
# gzip), which chunks every message. The WebSocket above is not checked: a message follows the end
# of a request, and whoami keeps the WebSocket open. The event stream ended when nc gave up; the
# proxy aborts it with a panic (http.ErrAbortHandler), and the middleware logs it with _aborted first.
for path in two big; do
  "$engine" exec "$id-traefik" wget -q -O /dev/null "http://127.0.0.1:8080/$path" || fail "no 200 from /$path"
done
gelf() { "$engine" exec "$id-traefik" cat /tmp/gelf.log 2> /dev/null || true; }
i=0
while [ $i -lt 10 ] && [ "$(gelf | grep -cE '"short_message":"GET /(two|big|sse) 200"')" -lt 3 ]; do i=$((i + 1)); sleep 1; done
msgs=$(gelf)
for want in ' plain plain .*"short_message":"GET / 200"' ' plain plain .*"short_message":"GET /two 200"' \
  ' chunked gzip .*"short_message":"GET /big 200"' ' plain plain .*"_aborted":1.*"short_message":"GET /sse 200"'; do
  printf '%s\n' "$msgs" | grep -E "$want" | grep -F '"version":"1.1"' | grep -q '"host":"' ||
    { printf '%s\n' "$msgs" >&2; fail "no GELF message with version, host and$want"; }
done
ports=$(printf '%s\n' "$msgs" | grep -F '"_middleware":"gelf@file"' | cut -d ' ' -f 1 | sort -u)
[ "$(printf '%s\n' "$ports" | wc -l)" -eq 1 ] || { printf '%s\n' "$msgs" >&2; fail "messages of gelf from more than one socket"; }
echo "yaegi $runtime: GELF messages of two routers arrived from one socket, chunked gzip from a third, the aborted stream with _aborted"
# Traefik's recovery middleware logs only http.ErrAbortHandler as an aborted request; any other
# value (Yaegi v1 turns a re-panic of interpreted code into a reflect.Value) is a recovered panic.
logs=$("$engine" logs "$id-traefik" 2>&1 || true)
printf '%s\n' "$logs" | grep -F 'Request has been aborted' | grep -qF ' - /sse]' &&
  ! printf '%s\n' "$logs" | grep -E 'Recovered from panic|: panic: ' >&2 ||
  fail "the abort panic of the event stream did not reach Traefik unchanged"
echo "yaegi $runtime: the abort panic reached Traefik unchanged"

# Masking: one client address in every address header (and, for /hash, in query and referer).
# /masked goes through gelf (mask), /hash through gelf-hash (hash, query redact). The raw address
# must not appear in any message; the masked or hashed values prove that the headers arrived.
raw=203.0.113.7
wget_ip() {
  "$engine" exec "$id-traefik" wget -q -O /dev/null --header "X-Forwarded-For: $raw" --header "X-Real-Ip: $raw" \
    --header "Forwarded: for=$raw" --header "True-Client-Ip: $raw" --header "Cf-Connecting-Ip: $raw" \
    --header "X-Client-Ip: $raw:4711" "$@"
}
wget_ip http://127.0.0.1:8080/masked || fail "no 200 from /masked"
wget_ip --header "Referer: https://example.org/r?ip=$raw#ip=$raw" "http://127.0.0.1:8080/hash?ip=$raw" || fail "no 200 from /hash"
i=0
while [ $i -lt 10 ] && [ "$(gelf | grep -cE '"short_message":"GET /(masked|hash) 200"')" -lt 2 ]; do i=$((i + 1)); sleep 1; done
masked=$(gelf | grep -F '"short_message":"GET /masked 200"' || true)
hashed=$(gelf | grep -F '"short_message":"GET /hash 200"' || true)
if printf '%s\n%s\n' "$masked" "$hashed" | grep -qF "$raw"; then
  printf '%s\n%s\n' "$masked" "$hashed" >&2; fail "the raw client address reached the GELF listener"
fi
printf '%s\n' "$masked" | grep -qF '"_forwarded_for":"203.0.113.0' ||
  { printf '%s\n' "$masked" >&2; fail "no masked _forwarded_for from /masked"; }
for field in _client_ip _forwarded_for _header_x_real_ip _header_forwarded _header_x_client_ip; do
  printf '%s\n' "$hashed" | grep -qE "\"$field\":\"[0-9a-f]{16}" ||
    { printf '%s\n' "$hashed" >&2; fail "no hashed $field from /hash"; }
done
printf '%s\n' "$hashed" | grep -qF '"_referer":"https://example.org/r?ip=REDACTED"' ||
  { printf '%s\n' "$hashed" >&2; fail "referer of /hash not redacted or not without fragment"; }
echo "yaegi $runtime: no raw client address at the GELF listener (mask and hash mode)"

# Reload: a changed host makes Traefik build new middleware instances; they must reuse the senders,
# so the next message comes from the same port and only one socket per sender (gelf, gelf-big) is
# connected to the listener (/proc/net/udp, 0100007F:2FA9 = 127.0.0.1:12201).
sed 's/^\( *\)protocol: udp$/&\
\1host: reloaded/' "$work/dynamic.yml" > "$work/reloaded.yml"
"$engine" exec -i "$id-traefik" sh -c 'cat > /etc/traefik/dynamic.yml' < "$work/reloaded.yml"
i=0
while [ $i -lt 30 ] && ! gelf | grep -q '"host":"reloaded"'; do
  "$engine" exec "$id-traefik" wget -q -O /dev/null http://127.0.0.1:8080/ 2> /dev/null || true
  i=$((i + 1)); sleep 1
done
gelf | grep '"host":"reloaded"' | cut -d ' ' -f 1 | sort -u | grep -qx "$ports" ||
  { gelf >&2; fail "no message after the reload, or one from a new socket"; }
sockets=$("$engine" exec "$id-traefik" awk '$3 == "0100007F:2FA9"' /proc/net/udp | wc -l)
[ "$sockets" -eq 2 ] || fail "$sockets sockets connected to the listener after the reload, want 2"
echo "yaegi $runtime: after a reload the senders and their sockets are reused"

# TCP and TLS: a message per request, null-byte framed, with the required fields and without the
# raw client address. /tcp/restart makes the listener close its TCP connection and listen again
# two seconds later; the sender must lose at most a few messages and come back on a new connection.
wget_ip http://127.0.0.1:8080/tcp || fail "no 200 from /tcp"
"$engine" exec "$id-traefik" wget -q -O /dev/null http://127.0.0.1:8080/tls || fail "no 200 from /tls"
i=0
while [ $i -lt 10 ] && [ "$(gelf | grep -cE ' (tcp|tls) plain .*"short_message":"GET /(tcp|tls) 200"')" -lt 2 ]; do i=$((i + 1)); sleep 1; done
for want in ' tcp plain .*"short_message":"GET /tcp 200"' ' tls plain .*"short_message":"GET /tls 200"'; do
  gelf | grep -E "$want" | grep -F '"version":"1.1"' | grep -q '"host":"' ||
    { gelf >&2; fail "no GELF message with version, host and$want"; }
done
tcp=$(gelf | grep -E ' tcp plain ')
printf '%s\n' "$tcp" | grep -qF '"_forwarded_for":"203.0.113.0' || { printf '%s\n' "$tcp" >&2; fail "no masked _forwarded_for over tcp"; }
if printf '%s\n' "$tcp" | grep -qF "$raw"; then printf '%s\n' "$tcp" >&2; fail "the raw client address reached the TCP listener"; fi
echo "yaegi $runtime: GELF over TCP and TLS arrived null-byte framed and masked"

before=$(gelf | grep -E ' tcp plain ' | cut -d ' ' -f 1 | sort -u)
"$engine" exec "$id-traefik" wget -q -O /dev/null http://127.0.0.1:8080/tcp/restart || fail "no 200 from /tcp/restart"
i=0
while [ $i -lt 20 ] && ! gelf | grep -qF '"short_message":"GET /tcp/after 200"'; do
  "$engine" exec "$id-traefik" wget -q -O /dev/null http://127.0.0.1:8080/tcp/after 2> /dev/null || true
  i=$((i + 1)); sleep 1
done
after=$(gelf | grep -F '"short_message":"GET /tcp/after 200"' | cut -d ' ' -f 1 | sort -u)
[ -n "$after" ] || { gelf >&2; fail "no TCP message after the listener restarted"; }
printf '%s\n' "$after" | grep -qxF "$before" && { gelf >&2; fail "TCP message after the restart came over the old connection"; }
echo "yaegi $runtime: TCP sender reconnected after the listener restarted ($((i)) s)"
