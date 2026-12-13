#!/bin/sh
# Builds a throwaway Traefik image with this plugin in local mode, the test tools of Dockerfile and
# the given dynamic configuration at /etc/traefik/dynamic.yml. Shared by the Yaegi load test
# (run.sh) and the Graylog integration test (test/integration/run.sh).
#
#   test/yaegi/build.sh TAG DYNAMIC_YML
#
# ENGINE selects the container CLI: docker (default, CI) or container (Apple container, local).
# The plugin and the configuration are baked into the image instead of bind-mounted, because a
# daemon reached through a socket or docker-in-docker does not see the job's files.
set -eu
tag=${1:?usage: $0 TAG DYNAMIC_YML}
dynamic=${2:?usage: $0 TAG DYNAMIC_YML}
engine=${ENGINE:-docker}
module=github.com/zeug-it/traefik-gelf-middleware
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
. "$root/test/images.env"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

plugin="$work/plugins-local/src/$module"
mkdir -p "$plugin"
cp "$root/go.mod" "$root/.traefik.yml" "$plugin/"
for f in "$root"/*.go; do case $f in *_test.go) ;; *) cp "$f" "$plugin/" ;; esac; done
cp "$dynamic" "$work/dynamic.yml"
cp -R "$here/Dockerfile" "$here/sse" "$here/gelf" "$work/"

# No -q: Apple container 1.7 hangs on "build -q" with redirected output.
"$engine" build --build-arg "TRAEFIK_IMAGE=$TRAEFIK_IMAGE" --build-arg "GO_IMAGE=$GO_IMAGE" -t "$tag" "$work" > "$work/build.log" 2>&1 ||
  { cat "$work/build.log" >&2; exit 1; }
