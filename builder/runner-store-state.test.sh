#!/usr/bin/env bash
# The runner's store path is hashed by `nix-store --verify --check-contents`, so
# nothing may write into it. The nixpkgs wrappers chdir into that path, and the
# Actions service client falls back to a relative cache directory there when it
# finds no application data directory. These tests pin the two halves of the
# fix: the cache is redirected under RUNNER_ROOT, and a copy an earlier boot
# left in the store path is removed so the path hashes as built again.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$here/entrypoint.sh"

fails=0
ok() { echo "ok: $1"; }
fail() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }

for f in setup_nix start_periodic_maintenance start_update_check start_builder_heartbeat remove_runner_store_cache; do
  declare -F "$f" >/dev/null || { echo "FAIL: entrypoint.sh has no $f" >&2; exit 1; }
done

work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT

# remove_runner_store_cache against a stand-in store path.
make_dist() {
  local d="$1"
  mkdir -p "$d/bin" "$d/lib"
  echo run >"$d/bin/run.sh"
}

dist="$work/dist-stale"
make_dist "$dist"
mkdir -p "$dist/GitHubActionsService/8.0/Cache/00000000-0000-0000-0000-000000000000"
echo x >"$dist/GitHubActionsService/8.0/Cache/LocationServerMap.xml"
chmod -R a-w "$dist/GitHubActionsService"
RUNNER_DIST="$dist" remove_runner_store_cache 2>/dev/null
if [ -e "$dist/GitHubActionsService" ]; then
  fail "the stale cache directory is still in the store path"
else
  ok "the stale cache directory is removed, including a read-only tree"
fi
if [ -f "$dist/bin/run.sh" ] && [ -d "$dist/lib" ]; then
  ok "the rest of the store path is untouched"
else
  fail "removing the cache touched other store path content"
fi

dist="$work/dist-clean"
make_dist "$dist"
rc=0
RUNNER_DIST="$dist" remove_runner_store_cache 2>/dev/null || rc=$?
if [ "$rc" -eq 0 ]; then ok "a store path without the cache directory is a no-op"; else fail "no-op case returned $rc"; fi

rc=0
RUNNER_DIST="" remove_runner_store_cache 2>/dev/null || rc=$?
if [ "$rc" -eq 0 ]; then ok "an unset RUNNER_DIST is a no-op"; else fail "unset RUNNER_DIST returned $rc"; fi

dist="$work/dist-link"
make_dist "$dist"
mkdir -p "$work/elsewhere"
echo keep >"$work/elsewhere/file"
ln -s "$work/elsewhere" "$dist/GitHubActionsService"
RUNNER_DIST="$dist" remove_runner_store_cache 2>/dev/null
if [ -f "$work/elsewhere/file" ]; then
  ok "a symlink in that place is never followed"
else
  fail "the removal followed a symlink out of the store path"
fi

# The removal runs at boot before the store is checked or repaired, so the
# repair has nothing left to fail on.
cleanup_line="$(grep -n '^  remove_runner_store_cache' "$here/entrypoint.sh" | head -n1 | cut -d: -f1)"
repair_line="$(grep -n '^  repair_store_at_boot' "$here/entrypoint.sh" | head -n1 | cut -d: -f1)"
if [ -n "$cleanup_line" ] && [ -n "$repair_line" ] && [ "$cleanup_line" -lt "$repair_line" ]; then
  ok "the stale cache is removed before the boot repair"
else
  fail "setup_nix does not call remove_runner_store_cache before repair_store_at_boot"
fi

# run_runner: both config.sh and run.sh see the redirect, and it is not inside
# the store path. Real work is stubbed, as in entrypoint-credentials.test.sh.
setup_nix() { :; }
start_periodic_maintenance() { :; }
start_update_check() { :; }
start_builder_heartbeat() { :; }

run_dist="$work/dist-run"
mkdir -p "$run_dist/bin"
cat >"$run_dist/bin/run.sh" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "${localappdata-UNSET}" >"$DUMP_DIR/run.sh"
SH
cat >"$run_dist/bin/config.sh" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "${localappdata-UNSET}" >"$DUMP_DIR/config.sh"
touch "$RUNNER_ROOT/.runner"
SH
chmod +x "$run_dist/bin/run.sh" "$run_dist/bin/config.sh"

run_case() {
  local label="$1" preset="${2:-}"
  local root="$work/root-$label" dumps="$work/dumps-$label"
  mkdir -p "$root" "$dumps"
  (
    unset localappdata
    [ -n "$preset" ] && export localappdata="$preset"
    export RUNNER_DIST="$run_dist" RUNNER_ROOT="$root" DUMP_DIR="$dumps"
    export GITHUB_OWNER=octocat GITHUB_REPOSITORY=demo GITHUB_RUNNER_TOKEN=t
    run_runner
  )
  echo "$root $dumps"
}

read -r root dumps <<<"$(run_case default)"
want="$root/.appdata"
for who in config.sh run.sh; do
  got="$(cat "$dumps/$who" 2>/dev/null || echo MISSING)"
  if [ "$got" = "$want" ]; then
    ok "default: $who runs with localappdata under RUNNER_ROOT"
  else
    fail "default: $who saw localappdata='$got', want '$want'"
  fi
done
if [ -d "$want" ]; then ok "default: the directory exists before the runner starts"; else fail "default: $want was not created"; fi
case "$want" in "$run_dist"/*) fail "default: the redirect is inside the store path" ;; *) ok "default: the redirect is outside the store path" ;; esac

read -r root dumps <<<"$(run_case preset "$work/operator-choice")"
got="$(cat "$dumps/run.sh" 2>/dev/null || echo MISSING)"
if [ "$got" = "$work/operator-choice" ]; then
  ok "an operator-set localappdata is kept"
else
  fail "operator-set localappdata was replaced by '$got'"
fi

if [ "$fails" -eq 0 ]; then
  echo "all runner store state tests passed"
  exit 0
else
  echo "$fails runner store state test(s) failed" >&2
  exit 1
fi
