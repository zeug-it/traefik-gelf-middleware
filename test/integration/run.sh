#!/bin/sh
# Graylog integration test: Graylog 7.2 (MongoDB, OpenSearch) takes GELF from Traefik with this
# plugin in local mode (compose.yml). The script creates a GELF UDP and a GELF TCP input over the
# REST API, sends requests with a known client address through Traefik (UDP, UDP gzip, TCP) and
# reads them back over the search API: message present, expected fields present, raw address
# absent. It also sends a message large enough to be chunked (plain and gzip) and checks that the
# TCP sender reconnects after the input restarts.
#
#   test/integration/run.sh
#
# ENGINE builds the Traefik image (docker or container, see test/yaegi/build.sh); the stack runs
# with "docker compose" (DOCKER_HOST may point at another daemon). LOG_DIR, if set, receives the
# container logs when the test fails.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
set -a
. "$root/test/images.env"
project="gelf-int-${CI_JOB_ID:-$$}"
TRAEFIK_TEST_IMAGE="$project-traefik"
# Throwaway credentials per run, never written to disk or printed.
GRAYLOG_PASSWORD_SECRET=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
password=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
GRAYLOG_ROOT_PASSWORD_SHA2=$(printf %s "$password" | sha256sum | cut -d ' ' -f 1)
set +a
compose() { docker compose -p "$project" -f "$here/compose.yml" "$@"; }
started=$(date +%s)

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && [ -n "${LOG_DIR:-}" ]; then
    mkdir -p "$LOG_DIR"
    compose logs --no-color --timestamps 2>&1 | sed -e "s/$GRAYLOG_PASSWORD_SECRET/[secret]/g" -e "s/$password/[secret]/g" \
      > "$LOG_DIR/compose.log" || true
  fi
  compose down -v --remove-orphans > /dev/null 2>&1 || true
  "${ENGINE:-docker}" image rm "$TRAEFIK_TEST_IMAGE" > /dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT
fail() { echo "graylog: $*" >&2; exit 1; }

sh "$root/test/yaegi/build.sh" "$TRAEFIK_TEST_IMAGE" "$here/dynamic.yml"
compose up -d --quiet-pull --wait --wait-timeout 300 > /dev/null 2>&1 ||
  { compose ps -a >&2; fail "stack did not become healthy"; }
echo "graylog: stack healthy after $(($(date +%s) - started)) s"

api() {
  compose exec -T graylog curl -fsS -u "admin:$password" -H 'X-Requested-By: integration-test' \
    -H 'Accept: application/json' -H 'Content-Type: application/json' "$@"
}
id_of() { sed -n 's/.*"id" *: *"\([0-9a-f]*\)".*/\1/p'; }

# The GELF TCP input splits at null bytes whatever use_null_delimiter says: GELFTCPInput overrides
# it (graylog2-server 7.2.3). The input is created with the form default false to prove that.
input() {
  api -X POST http://127.0.0.1:9000/api/system/inputs -d "{\"title\":\"$1\",\"type\":\"org.graylog2.inputs.gelf.$2\",\"global\":true,\"configuration\":{\"bind_address\":\"0.0.0.0\",\"port\":12201,\"recv_buffer_size\":262144$3}}" | id_of
}
udp_id=$(input 'gelf udp' udp.GELFUDPInput '')
tcp_id=$(input 'gelf tcp' tcp.GELFTCPInput ',"use_null_delimiter":false')
[ -n "$udp_id" ] && [ -n "$tcp_id" ] || fail "inputs not created"
i=0
while [ $i -lt 60 ] && [ "$(api http://127.0.0.1:9000/api/system/inputstates | grep -o '"state":"RUNNING"' | wc -l)" -lt 2 ]; do
  i=$((i + 1)); sleep 1
done
[ $i -lt 60 ] || fail "inputs not running after 60 s"
echo "graylog: GELF UDP and GELF TCP (use_null_delimiter false) inputs running"

raw=203.0.113.7
run=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
get() { compose exec -T traefik wget -q -O /dev/null --header "X-Forwarded-For: $raw" "$@"; }
i=0
until get "http://127.0.0.1:8080/udp/ready" 2> /dev/null; do
  i=$((i + 1)); [ $i -lt 30 ] || fail "no 200 from whoami through Traefik"; sleep 1
done

# search PATH: the newest message with that request path, as JSON (without Accept: CSV variant).
search() {
  api -G --data-urlencode "query=request_path:\"$1\"" --data-urlencode range=600 --data-urlencode limit=1 \
    http://127.0.0.1:9000/api/search/universal/relative
}
# found PATH [SECONDS]: wait until Graylog has indexed a message with that request path.
found() {
  n=0
  while [ $n -lt "${2:-60}" ]; do
    msg=$(search "$1")
    case $msg in *'"total_results":0'*) ;; *'"total_results":'*) return 0 ;; esac
    n=$((n + 1)); sleep 1
  done
  return 1
}
# check LABEL PATH: message present with the GELF fields, the masked address and not the raw one.
check() {
  found "$2" || fail "$1: no message for $2 in Graylog"
  for field in source message timestamp level request_method request_path request_protocol request_host \
    status response_size duration_ms client_ip forwarded_for user_agent middleware; do
    printf '%s' "$msg" | grep -qF "\"$field\":" || { printf '%s\n' "$msg" >&2; fail "$1: field $field missing"; }
  done
  for want in '"status":200' '"level":6' '"client_ip":"203.0.113.0"' '"forwarded_for":"203.0.113.0"'; do
    printf '%s' "$msg" | grep -qF "$want" || { printf '%s\n' "$msg" >&2; fail "$1: $want missing"; }
  done
  if printf '%s' "$msg" | grep -qF "$raw"; then printf '%s\n' "$msg" >&2; fail "$1: raw client address in Graylog"; fi
  echo "graylog: $1 message with all fields, address masked"
}

get "http://127.0.0.1:8080/udp/$run" || fail "no 200 from /udp"
check udp "/udp/$run"
get "http://127.0.0.1:8080/tcp/$run" || fail "no 200 from /tcp"
check tcp "/tcp/$run"

# Large messages: a 1800-byte random path and a 1800-byte user agent need several 1420-byte chunks
# (gelf-udp); gelf-gzip compresses first and chunks at 300 bytes. Hex compresses only about half.
long=$(head -c 900 /dev/urandom | od -An -tx1 | tr -d ' \n')
for kind in udp gzip; do
  get --header "User-Agent: $long" "http://127.0.0.1:8080/$kind/big-$run/$long" || fail "no 200 from /$kind/big"
  check "$kind chunked" "/$kind/big-$run/$long"
done

# Stop and start the TCP input: Graylog closes the sender's connection. The first write after
# that may still succeed and be lost, so send until a message arrives over the new connection.
api -X DELETE "http://127.0.0.1:9000/api/system/inputstates/$tcp_id" > /dev/null || fail "TCP input not stopped"
sleep 2
api -X PUT "http://127.0.0.1:9000/api/system/inputstates/$tcp_id" > /dev/null || fail "TCP input not started"
i=0
until found "/tcp/after-$run" 1; do
  i=$((i + 1)); [ $i -le 30 ] || fail "no TCP message after the input restarted"
  get "http://127.0.0.1:8080/tcp/after-$run" 2> /dev/null || true
done
echo "graylog: TCP sender reconnected after the input restarted ($i requests)"
# Memory per container for sizing the CI host; names and usage only.
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' $(compose ps -q) 2> /dev/null | sed 's/^/graylog: memory /' || true
echo "graylog: passed in $(($(date +%s) - started)) s"
