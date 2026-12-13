#!/bin/sh
# Checks the required fields of .traefik.yml that Traefik and the plugin catalog read: displayName,
# type middleware, import equal to the module path in go.mod, summary and testData.
# shortcut: line-based, no YAML parser; top-level keys must stay on one line each.
set -eu
cd "$(git rev-parse --show-toplevel)"
module=$(sed -n 's/^module[[:space:]]\{1,\}//p' go.mod)
status=0
need() { # need <description> <extended regex on .traefik.yml>
  grep -Eq "$2" .traefik.yml || { echo "check-manifest: .traefik.yml lacks $1" >&2; status=1; }
}
need "displayName" '^displayName:[[:space:]]*[^[:space:]]'
need "type: middleware" '^type:[[:space:]]*middleware[[:space:]]*$'
need "import: $module" "^import:[[:space:]]*$module[[:space:]]*\$"
need "summary" '^summary:[[:space:]]*[^[:space:]]'
need "testData with at least one entry" '^testData:[[:space:]]*$'
# testData must not be empty: Traefik refuses a manifest whose testData is missing.
awk '/^testData:/ { on = 1; next } on && /^[^[:space:]#]/ { exit } on && /^[[:space:]]+[^[:space:]#]/ { found = 1 }
  END { exit !found }' .traefik.yml || { echo "check-manifest: testData is empty" >&2; status=1; }
[ "$status" = 0 ] && echo "check-manifest: ok ($module)"
exit "$status"
