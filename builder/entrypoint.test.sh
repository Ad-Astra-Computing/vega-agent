#!/usr/bin/env bash
# Unit tests for resolve_sandbox's decision tree (builder/entrypoint.sh).
#
# The real probe runs a Nix build, which needs a container; here we source the
# entrypoint (its main() is guarded, so nothing runs) and stub probe_sandbox to
# return each outcome, then assert resolve_sandbox's stdout and exit status. This
# pins the set -e interactions: an `auto` fallback must NOT be turned into a hard
# exit by errexit, and a `true` failure MUST abort.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$here/entrypoint.sh"
set +e  # the driver inspects non-zero returns; do not let them abort the run.

fails=0
PROBE_RC=0
probe_sandbox() { return "$PROBE_RC"; }  # stub: outcome set per case via PROBE_RC

# check <name> <VEGA_NIX_SANDBOX> <probe_rc> <expect_rc> <expect_out>
check() {
  local name="$1" env_val="$2" probe_rc="$3" want_rc="$4" want_out="$5"
  PROBE_RC="$probe_rc"
  local out rc
  out="$(VEGA_NIX_SANDBOX="$env_val" resolve_sandbox 2>/dev/null)"
  rc=$?
  if [ "$rc" != "$want_rc" ] || [ "$out" != "$want_out" ]; then
    echo "FAIL: $name -> rc=$rc out='$out' (want rc=$want_rc out='$want_out')" >&2
    fails=$((fails + 1))
  else
    echo "ok: $name"
  fi
}

# explicit off: never probes
check "false stays false"            false  0  0 false
# explicit true: probe decides, failure is fatal (no silent unsandboxed build)
check "true + works"                 true   0  0 true
check "true + no userns -> fatal"    true  10  1 ""
check "true + unrelated -> fatal"    true   1  1 ""
# auto (default): downgrade to relaxed only on a real userns failure
check "auto + works"                 auto   0  0 true
check "auto + no userns -> relaxed"  auto  10  0 relaxed
check "auto + unrelated -> fatal"    auto   1  1 ""
# unset env defaults to auto
check "unset defaults to auto"       ""     0  0 true
# unknown value falls through to the auto arm
check "garbage -> auto behavior"     yes    0  0 true

# enforce_required_sandbox: holds the "true means GUARANTEED sandboxed" contract
# against an operator-mounted nix.conf, i.e. effective sandbox=true AND
# sandbox-fallback=false. Stub the effective settings.
EFF_SANDBOX=true
EFF_FALLBACK=false
effective_setting() {
  case "$1" in
    sandbox) printf '%s' "$EFF_SANDBOX" ;;
    sandbox-fallback) printf '%s' "$EFF_FALLBACK" ;;
  esac
}

# enforce <name> <VEGA_NIX_SANDBOX> <eff_sandbox> <eff_fallback> <want_rc>
enforce() {
  local name="$1" env_val="$2" eff_sb="$3" eff_fb="$4" want_rc="$5"
  EFF_SANDBOX="$eff_sb"; EFF_FALLBACK="$eff_fb"
  local rc
  VEGA_NIX_SANDBOX="$env_val" enforce_required_sandbox 2>/dev/null
  rc=$?
  if [ "$rc" != "$want_rc" ]; then
    echo "FAIL: enforce $name -> rc=$rc (want $want_rc)" >&2
    fails=$((fails + 1))
  else
    echo "ok: enforce $name"
  fi
}

enforce "auto never enforces"           auto  false false 0
enforce "false never enforces"          false false true  0
enforce "true + sandbox=true,fb=false"  true  true  false 0
enforce "true + fb=true fatal"          true  true  true  1
enforce "true + sandbox=false fatal"    true  false false 1
enforce "true + sandbox=relaxed fatal"  true  relaxed false 1
enforce "true + both unset fatal"       true  ""    ""    1

# gc_enabled: periodic store GC gate. On by default; off via VEGA_GC in
# {false,0,off} or for an ephemeral runner.
# gc <name> <VEGA_GC> <VEGA_RUNNER_EPHEMERAL> <want_rc> (0=enabled, 1=disabled)
gc() {
  local name="$1" vgc="$2" eph="$3" want_rc="$4" rc=0
  VEGA_GC="$vgc" VEGA_RUNNER_EPHEMERAL="$eph" gc_enabled || rc=$?
  if [ "$rc" != "$want_rc" ]; then
    echo "FAIL: gc $name -> rc=$rc (want $want_rc)" >&2
    fails=$((fails + 1))
  else
    echo "ok: gc $name"
  fi
}

gc "default on"             ""      false 0
gc "explicit true on"       true    false 0
gc "false disables"         false   false 1
gc "0 disables"             0       false 1
gc "off disables"           off     false 1
gc "ephemeral disables"     true    true  1
gc "off+ephemeral disabled" false   true  1
gc "False (case-insensitive)" False   false 1
gc "OFF (case-insensitive)"   OFF     false 1

# store_verify_enabled: same gate shape as gc_enabled, own env var.
# sv <name> <VEGA_STORE_VERIFY> <VEGA_RUNNER_EPHEMERAL> <want_rc> (0=enabled, 1=disabled)
sv() {
  local name="$1" vsv="$2" eph="$3" want_rc="$4" rc=0
  VEGA_STORE_VERIFY="$vsv" VEGA_RUNNER_EPHEMERAL="$eph" store_verify_enabled || rc=$?
  if [ "$rc" != "$want_rc" ]; then
    echo "FAIL: sv $name -> rc=$rc (want $want_rc)" >&2
    fails=$((fails + 1))
  else
    echo "ok: sv $name"
  fi
}

sv "default on"         ""    false 0
sv "explicit true on"   true  false 0
sv "false disables"     false false 1
sv "0 disables"         0     false 1
sv "off disables"       off   false 1
sv "ephemeral disables" true  true  1

# store_verify_once / repair_store_at_boot: the control flow around Nix's own
# corruption detection (store-verify.test.sh proves the detection itself).
# nix-store is stubbed as a function: NIXSTORE_RC is its exit status, and it
# appends its arguments to a file because the callers run it in a $(...)
# subshell, where a variable assignment would never reach this script.
sv_tmp="$(mktemp -d)"
STORE_CORRUPT_MARKER="$sv_tmp/var/store-corrupt"
STORE_CHECK_LAST="$sv_tmp/var/store-corrupt.last"
STORE_REPAIR_LAST="$sv_tmp/var/store-repair.last"
STORE_MAINT_STAMP="$sv_tmp/var/maintenance-last"
NIXSTORE_LOG="$sv_tmp/calls"
NIXSTORE_RC=0
# shellcheck disable=SC2329  # called indirectly, by the functions under test
nix-store() { echo "$*" >>"$NIXSTORE_LOG"; echo "stub output"; return "$NIXSTORE_RC"; }
calls() { cat "$NIXSTORE_LOG" 2>/dev/null; }
reset_calls() { : >"$NIXSTORE_LOG"; }
assert() {
  if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1" >&2; fails=$((fails + 1)); fi
}

# shellcheck disable=SC2016  # assertions are eval'd later, on purpose
{
reset_calls; NIXSTORE_RC=0; rc=0; store_verify_once || rc=$?
assert "verify clean returns 0"            '[ "$rc" = 0 ]'
assert "verify clean removes the marker"   '[ ! -e "$STORE_CORRUPT_MARKER" ]'
assert "verify ran --check-contents"       '[[ "$(calls)" == *--check-contents* ]]'
assert "verify never repairs"              '[[ "$(calls)" != *--repair* ]]'

reset_calls; NIXSTORE_RC=1; rc=0; store_verify_once || rc=$?
assert "verify corrupt returns non-zero"   '[ "$rc" != 0 ]'
assert "verify corrupt records the output" 'grep -q "stub output" "$STORE_CORRUPT_MARKER"'
assert "verify corrupt still never repairs" '[[ "$(calls)" != *--repair* ]]'

# A marker that cannot be written must fail closed, without checking at all.
# A path under a regular file fails even for root, where a mode would not.
saved_marker="$STORE_CORRUPT_MARKER"
: >"$sv_tmp/plainfile"; STORE_CORRUPT_MARKER="$sv_tmp/plainfile/store-corrupt"
reset_calls; NIXSTORE_RC=0; rc=0; store_verify_once 2>/dev/null || rc=$?
assert "unwritable marker fails closed"    '[ "$rc" != 0 ] && [ -z "$(calls)" ]'
STORE_CORRUPT_MARKER="$saved_marker"

echo check-in-progress >"$STORE_CORRUPT_MARKER"
reset_calls; NIXSTORE_RC=0; rc=0; repair_store_at_boot 2>/dev/null || rc=$?
assert "interrupted check repairs at boot" '[ "$rc" = 0 ] && [[ "$(calls)" == *--repair* ]]'
assert "boot repair clears the marker"     '[ ! -e "$STORE_CORRUPT_MARKER" ]'

reset_calls; rc=0; repair_store_at_boot 2>/dev/null || rc=$?
assert "boot without a marker is a no-op"  '[ "$rc" = 0 ] && [ -z "$(calls)" ]'

printf 'corrupt\nold\n' >"$STORE_CORRUPT_MARKER"
reset_calls; NIXSTORE_RC=1; rc=0; repair_store_at_boot 2>/dev/null || rc=$?
assert "unrepairable store refuses to boot" '[ "$rc" != 0 ]'
assert "unrepairable store records repair-failed" '[ "$(head -n1 "$STORE_CORRUPT_MARKER")" = repair-failed ]'

reset_calls; NIXSTORE_RC=0; rc=0; repair_store_at_boot 2>/dev/null || rc=$?
assert "a failed repair is not retried on restart" '[ "$rc" != 0 ] && [ -z "$(calls)" ]'

# A marker that cannot take the repair-failed state must not be repaired, or
# a full volume would repeat a whole-store repair on every restart. A
# directory in its place is present but unwritable, even for root.
rm -f "$STORE_CORRUPT_MARKER"; mkdir "$STORE_CORRUPT_MARKER"
reset_calls; NIXSTORE_RC=0; rc=0; repair_store_at_boot 2>/dev/null || rc=$?
assert "unrecordable repair is not attempted" '[ "$rc" != 0 ] && [ -z "$(calls)" ]'
rmdir "$STORE_CORRUPT_MARKER"
}
unset -f nix-store
rm -rf "$sv_tmp"

# Store maintenance scheduling. A failed content check stops the container and
# the restart policy reruns the boot path, so the check must keep its evidence,
# stay out of a running job's way, and not re-arm the interval on every boot.
# shellcheck disable=SC2016,SC2034,SC2115  # assertions are eval'd later, so the variables they read look unused
{
mt_tmp="$(mktemp -d)"
STORE_CORRUPT_MARKER="$mt_tmp/var/store-corrupt"
STORE_CHECK_LAST="$mt_tmp/var/store-check-last"
STORE_REPAIR_LAST="$mt_tmp/var/store-repair-last"
STORE_MAINT_STAMP="$mt_tmp/var/store-maintenance-last"
RUNNER_PROC_DIR="$mt_tmp/proc"
STORE_VERIFY_POLL=0.02
NIXSTORE_LOG="$mt_tmp/calls"
NIXSTORE_SEQ="$mt_tmp/seq"
mkdir -p "$RUNNER_PROC_DIR"
# nix-store pops one exit status per call from NIXSTORE_SEQ (0 when empty) and
# records whether a job was running at the moment of the call. State lives in
# files because the callers run it inside $(...).
# shellcheck disable=SC2329  # called indirectly, by the functions under test
nix-store() {
  local rc=0
  if [ -s "$NIXSTORE_SEQ" ]; then
    rc="$(head -n1 "$NIXSTORE_SEQ")"
    tail -n +2 "$NIXSTORE_SEQ" >"$NIXSTORE_SEQ.next"; mv "$NIXSTORE_SEQ.next" "$NIXSTORE_SEQ"
  fi
  { [ -e "$RUNNER_PROC_DIR/42/comm" ] && echo "job-active $*" || echo "idle $*"; } >>"$NIXSTORE_LOG"
  if [ "${NIXSTORE_JOB_STARTS:-0}" = 1 ] && [ "$rc" != 0 ]; then
    mkdir -p "$RUNNER_PROC_DIR/42"; echo Runner.Worker >"$RUNNER_PROC_DIR/42/comm"
    (sleep 0.15; rm -rf "$RUNNER_PROC_DIR/42") >/dev/null 2>&1 &
  fi
  printf 'path /nix/store/aaa-x was modified!\nsecond line\n'
  return "$rc"
}
mt_reset() { : >"$NIXSTORE_LOG"; : >"$NIXSTORE_SEQ"; rm -rf "$mt_tmp/var" "$RUNNER_PROC_DIR/42"; NIXSTORE_JOB_STARTS=0; }
mt_calls() { wc -l <"$NIXSTORE_LOG" | tr -d ' '; }
start_job() { mkdir -p "$RUNNER_PROC_DIR/42"; echo Runner.Worker >"$RUNNER_PROC_DIR/42/comm"; }
stop_job() { rm -rf "$RUNNER_PROC_DIR/42"; }

mt_reset
rc=0; runner_job_active || rc=$?
assert "no Runner.Worker means no job"          '[ "$rc" != 0 ]'
mkdir -p "$RUNNER_PROC_DIR/7"; echo bash >"$RUNNER_PROC_DIR/7/comm"
rc=0; runner_job_active || rc=$?
assert "another process is not a job"           '[ "$rc" != 0 ]'
start_job; rc=0; runner_job_active || rc=$?
assert "Runner.Worker means a job"              '[ "$rc" = 0 ]'
stop_job; rm -rf "$RUNNER_PROC_DIR/7"

# A failed check keeps what Nix said, in the log and in a file that outlives
# the marker and the boot repair.
mt_reset; echo 1 >"$NIXSTORE_SEQ"
err="$(store_verify_once 2>&1 >/dev/null)"; rc=$?
assert "failed check logs the nix output"       '[[ "$err" == *"aaa-x was modified"* ]]'
assert "failed check keeps the output in a file" 'grep -q "aaa-x was modified" "$STORE_CHECK_LAST"'
echo 0 >"$NIXSTORE_SEQ"; rc=0; repair_store_at_boot 2>/dev/null || rc=$?
assert "boot repair succeeds on that marker"    '[ "$rc" = 0 ] && [ ! -e "$STORE_CORRUPT_MARKER" ]'
assert "the failed-check output survives repair" 'grep -q "aaa-x was modified" "$STORE_CHECK_LAST"'
assert "boot repair keeps its own output"       'grep -q "second line" "$STORE_REPAIR_LAST"'
assert "a successful repair counts as a check"  '[ -s "$STORE_MAINT_STAMP" ]'
mt_reset
echo 0 >"$NIXSTORE_SEQ"; store_verify_once >/dev/null 2>&1
assert "a passing check leaves no output file"  '[ ! -e "$STORE_CHECK_LAST" ]'

# Waiting for an idle runner.
mt_reset; start_job; (sleep 0.15; stop_job) &
t0=$(date +%s%N); wait_for_idle_runner 2>/dev/null; waited=$(( ($(date +%s%N) - t0) / 1000000 ))
assert "waits until the job ends"               '[ "$waited" -ge 120 ]'
mt_reset; t0=$(date +%s%N); wait_for_idle_runner 2>/dev/null; waited=$(( ($(date +%s%N) - t0) / 1000000 ))
assert "an idle runner does not wait"           '[ "$waited" -lt 200 ]'

mt_reset; start_job; (sleep 0.15; stop_job) &
echo 0 >"$NIXSTORE_SEQ"; rc=0; store_verify_when_idle 2>/dev/null || rc=$?
assert "the check never starts during a job"    '[ "$rc" = 0 ] && ! grep -q job-active "$NIXSTORE_LOG"'

mt_reset; echo 1 >"$NIXSTORE_SEQ"; rc=0; store_verify_when_idle 2>/dev/null || rc=$?
assert "a failure with no job is final"         '[ "$rc" != 0 ] && [ "$(mt_calls)" = 1 ]'

mt_reset; printf '1\n0\n' >"$NIXSTORE_SEQ"; NIXSTORE_JOB_STARTS=1
rc=0; store_verify_when_idle 2>/dev/null || rc=$?
assert "a failure beside a job is rechecked idle" '[ "$rc" = 0 ] && [ "$(mt_calls)" = 2 ] && ! tail -n1 "$NIXSTORE_LOG" | grep -q job-active'

mt_reset; printf '1\n1\n' >"$NIXSTORE_SEQ"; NIXSTORE_JOB_STARTS=1
rc=0; store_verify_when_idle 2>/dev/null || rc=$?
assert "a failure that repeats is final"        '[ "$rc" != 0 ]'
mt_reset

# duration_seconds and the first sleep of a cycle.
for pair in "90:90" "30s:30" "30m:1800" "1h:3600" "7d:604800"; do
  got="$(duration_seconds "${pair%%:*}")"
  assert "duration_seconds ${pair%%:*}"         '[ "$got" = "${pair##*:}" ]'
done
rc=0; duration_seconds nonsense >/dev/null 2>&1 || rc=$?
assert "duration_seconds rejects nonsense"      '[ "$rc" != 0 ]'

mt_reset; mkdir -p "$mt_tmp/var"
assert "no stamp sleeps the initial delay"      '[ "$(maintenance_first_sleep 7d 1h)" = 1h ]'
date +%s >"$STORE_MAINT_STAMP"
got="$(maintenance_first_sleep 7d 1h)"
assert "a fresh stamp sleeps out the interval"  '[ "$got" -gt 604000 ] && [ "$got" -le 604800 ]'
echo $(( $(date +%s) - 604800 + 600 )) >"$STORE_MAINT_STAMP"
assert "a stamp near due still waits the delay" '[ "$(maintenance_first_sleep 7d 1h)" = 3600 ]'
echo $(( $(date +%s) - 700000 )) >"$STORE_MAINT_STAMP"
assert "an overdue stamp sleeps the initial delay" '[ "$(maintenance_first_sleep 7d 1h)" = 3600 ]'
echo $(( $(date +%s) + 99999 )) >"$STORE_MAINT_STAMP"
assert "a stamp in the future is ignored"       '[ "$(maintenance_first_sleep 7d 1h)" = 1h ]'
echo junk >"$STORE_MAINT_STAMP"
assert "an unreadable stamp is ignored"         '[ "$(maintenance_first_sleep 7d 1h)" = 1h ]'
rm -f "$STORE_MAINT_STAMP"
assert "an unparsable interval keeps the delay" '[ "$(maintenance_first_sleep nonsense 1h)" = 1h ]'

# One cycle: GC, content check, runtime check, then the stamp.
# The real stop_runner ends the process, so the stub does too and each cycle
# runs in a subshell.
# shellcheck disable=SC2329  # called indirectly, by the functions under test
stop_runner() { echo "$1" >"$mt_tmp/stopped"; exit 1; }
# shellcheck disable=SC2329
nix-collect-garbage() { echo "0 store paths deleted, 0.0 KiB freed"; }
mt_reset; echo 0 >"$NIXSTORE_SEQ"; rm -f "$mt_tmp/stopped"; rc=0
( VEGA_GC=true VEGA_STORE_VERIFY=true maintenance_cycle ) 2>/dev/null || rc=$?
assert "a passing cycle writes the stamp"       '[ "$rc" = 0 ] && [ -s "$STORE_MAINT_STAMP" ] && [ ! -e "$mt_tmp/stopped" ]'
mt_reset; echo 1 >"$NIXSTORE_SEQ"; rm -f "$mt_tmp/stopped"; rc=0
( VEGA_GC=true VEGA_STORE_VERIFY=true maintenance_cycle ) 2>/dev/null || rc=$?
assert "a failing cycle stops the runner"       '[ "$rc" != 0 ] && grep -q "corrupted paths" "$mt_tmp/stopped"'
assert "a failing cycle writes no stamp"        '[ ! -e "$STORE_MAINT_STAMP" ]'
mt_reset
}
unset -f nix-store nix-collect-garbage stop_runner
rm -rf "$mt_tmp"

# nix_conf_contents: the generated nix.conf must substitute from the Vega cache
# (with its key trusted) in addition to cache.nixos.org, and still append the
# operator's extra caches. This pins the fix for the builder that could not
# substitute its own prior outputs and recompiled everything from source.
conf_has() {
  local name="$1" conf="$2" want="$3"
  if printf '%s\n' "$conf" | grep -qF "$want"; then
    echo "ok: conf $name"
  else
    echo "FAIL: conf $name -> missing '$want' in:"$'\n'"$conf" >&2
    fails=$((fails + 1))
  fi
}

conf="$(VEGA_EXTRA_SUBSTITUTERS="https://extra.example" \
        VEGA_EXTRA_TRUSTED_PUBLIC_KEYS="extra.example-1:AAAA=" \
        nix_conf_contents true)"
conf_has "substituters incl vega + extra" "$conf" \
  "substituters = https://cache.nixos.org https://vega-cache.dev https://extra.example"
conf_has "keys incl nixos" "$conf" "cache.nixos.org-1:"
conf_has "keys incl vega" "$conf" \
  "vega-cache-1:cPagS1g69NQGwlBCyTTeKav/NhlN8a7ixuj2uLOkHrQ="
conf_has "keys incl extra" "$conf" "extra.example-1:AAAA="
conf_has "sandbox true pins fallback off" "$conf" "sandbox-fallback = false"
conf="$(nix_conf_contents relaxed)"
conf_has "relaxed keeps vega substituter" "$conf" "https://vega-cache.dev"
if printf '%s\n' "$conf" | grep -q "sandbox-fallback"; then
  echo "FAIL: conf relaxed must not set sandbox-fallback" >&2
  fails=$((fails + 1))
else
  echo "ok: conf relaxed omits sandbox-fallback"
fi

# init_store + preflight_boot_closure: the store logic behind the persistent
# /nix volume. Stub nix-store, point NIX_STATE at a scratch directory and pin:
# (a) the baked closure registration is loaded on EVERY boot (the old marker
# file skipped it after a recovery copy, leaving the copies unregistered and
# GC-deletable); (b) the preflight refuses to start a runner whose own runtime
# is missing or unregistered, instead of letting it accept jobs it cannot run.
NIX_STORE_CALLS=()
CHECK_VALIDITY_RC=0
QR_OUTPUT=""
nix-store() {
  NIX_STORE_CALLS+=("$*")
  case "$1" in
    --check-validity) return "$CHECK_VALIDITY_RC" ;;
    -qR) [ -n "$QR_OUTPUT" ] && printf '%s\n' "$QR_OUTPUT" ;;
  esac
  return 0
}

tmp="$(mktemp -d)"
NIX_STATE="$tmp/var/nix"
mkdir -p "$NIX_STATE/db"
: > "$NIX_STATE/db/db.sqlite"                     # store already initialized
VEGA_NIX_REGINFO="$tmp/nix-registration"
printf 'reginfo' > "$VEGA_NIX_REGINFO"
# A marker exactly as the old code would have written it for THIS registration
# (first 32 hex of its sha256). The old init_store skipped load-db when it
# existed; the new one must ignore it and load anyway.
: > "$NIX_STATE/db/.vega-registered-$(sha256sum "$VEGA_NIX_REGINFO" | cut -c1-32)"

loaddb_count() {
  local n=0 c
  for c in ${NIX_STORE_CALLS[@]+"${NIX_STORE_CALLS[@]}"}; do
    case "$c" in *--load-db*) n=$((n + 1)) ;; esac
  done
  printf '%s' "$n"
}

init_store
init_store
if [ "$(loaddb_count)" = 2 ]; then
  echo "ok: init_store loads the registration on every boot"
else
  echo "FAIL: init_store -> load-db ran $(loaddb_count) time(s), want 2 (must not be skipped by a marker)" >&2
  fails=$((fails + 1))
fi

# preflight <name> <builder_root> <runner_dist> <validity_rc> <qr_output> <want_rc>
preflight() {
  local name="$1" root="$2" dist="$3" validity="$4" qr="$5" want_rc="$6" rc=0
  CHECK_VALIDITY_RC="$validity"
  QR_OUTPUT="$qr"
  VEGA_BUILDER_ROOT="$root" RUNNER_DIST="$dist" preflight_boot_closure 2>/dev/null || rc=$?
  if [ "$rc" != "$want_rc" ]; then
    echo "FAIL: preflight $name -> rc=$rc (want $want_rc)" >&2
    fails=$((fails + 1))
  else
    echo "ok: preflight $name"
  fi
}

root="$tmp/store/builder-root"; dist="$tmp/store/github-runner"
mkdir -p "$root" "$dist/bin"
: > "$dist/bin/run.sh"
preflight "healthy closure passes"    "$root"         "$dist" 0 ""              0
preflight "missing path fails"        "$tmp/store/no" "$dist" 0 ""              1
preflight "unregistered path fails"   "$root"         "$dist" 1 ""              1
# load-db registers rows without touching files: a closure member can be
# registered yet absent after a partial reseed. The preflight must walk the
# closure, not just the roots.
preflight "ghost closure member fails" "$root"        "$dist" 0 "$tmp/store/no" 1
preflight "present closure member ok"  "$root"        "$dist" 0 "$root"         0
rm "$dist/bin/run.sh"
preflight "missing run.sh fails"      "$root"         "$dist" 0 ""              1

# runner_runtime_missing: the periodic GC backstop's trigger.
rr() {
  local name="$1" dist="$2" want_rc="$3" rc=0
  RUNNER_DIST="$dist" runner_runtime_missing || rc=$?
  if [ "$rc" != "$want_rc" ]; then
    echo "FAIL: rr $name -> rc=$rc (want $want_rc)" >&2
    fails=$((fails + 1))
  else
    echo "ok: rr $name"
  fi
}
rr "runtime gone triggers"    "$dist" 0
: > "$dist/bin/run.sh"
rr "runtime present does not" "$dist" 1
rr "unset RUNNER_DIST does not" ""    1
rm -rf "$tmp"

# parse_bytes / resolve_free_space: the disk guard. Without min-free, Nix only
# collects between builds, so a build cycle bigger than the free space takes the
# HOST to zero rather than failing the build. store_fs_bytes is stubbed, since
# the filesystem size is a property of the host, not of this logic.
pb() {
  local name="$1" in="$2" want="$3" got rc=0
  got="$(parse_bytes "$in")" || rc=$?
  if [ "$want" = FAIL ]; then
    if [ "$rc" = 0 ]; then
      echo "FAIL: parse_bytes $name -> accepted '$in' as $got" >&2; fails=$((fails + 1))
    else echo "ok: parse_bytes $name"; fi
  elif [ "$got" != "$want" ]; then
    echo "FAIL: parse_bytes $name -> $got (want $want)" >&2; fails=$((fails + 1))
  else echo "ok: parse_bytes $name"; fi
}
pb "plain bytes"  "1024"    1024
pb "G suffix"     "25G"     $((25 * 1024 * 1024 * 1024))
pb "GiB suffix"   "60GiB"   $((60 * 1024 * 1024 * 1024))
pb "M suffix"     "512M"    $((512 * 1024 * 1024))
pb "zero"         "0"       0
pb "not a number" "lots"    FAIL
pb "empty"        ""        FAIL
pb "bad unit"     "25X"     FAIL
# Shell arithmetic is int64 and wraps silently. One overflow yields a negative
# max-free (Nix refuses to run, a confusing boot failure), another yields 0,
# which turns the floor OFF. Neither may be reachable from a typo.
pb "absurd value"  "99999999999999999999G" FAIL
pb "int64 edge"    "9223372036854775807G"  FAIL
pb "large but ok"  "999G"   $((999 * 1024 * 1024 * 1024))

fs() {
  local name="$1" want_min="$3" want_max="$4" got
  # A distinct global: resolve_free_space declares its own `local total`, which
  # under bash's dynamic scoping would shadow a same-named variable here.
  STUB_FS_BYTES="$2"
  # SC2329: invoked indirectly, by resolve_free_space.
  # shellcheck disable=SC2329
  store_fs_bytes() { echo "$STUB_FS_BYTES"; }
  got="$(resolve_free_space)"
  if [ "$got" != "$want_min $want_max" ]; then
    echo "FAIL: free-space $name -> '$got' (want '$want_min $want_max')" >&2; fails=$((fails + 1))
  else echo "ok: free-space $name"; fi
}
G=$((1024 * 1024 * 1024))
# The shape that prompted this: a large shared host. 10%/25% of 896 GB would be
# 83/208 GiB, so the caps land on the values proven to hold that machine.
fs "large shared host caps at 25/60 GiB" 896000000000 $((25 * G)) $((60 * G))
# A modest CI runner must NOT inherit a 25 GiB floor it can never satisfy: it
# would sit permanently under the threshold and collect on every check.
fs "20 GB runner scales down"  20000000000 2000000000 5000000000
# Small enough that the percentage floor and cap collide: max must still exceed
# min, or Nix would collect on every check and never clear the condition.
fs "tiny disk keeps max above min" 4000000000 $((1 * G)) $((2 * G))
# df unreadable: fall back to the floor rather than leaving the disk unguarded.
fs "unreadable df falls back to floor" "" $((1 * G)) $((2 * G))

STUB_FS_BYTES=896000000000; store_fs_bytes() { echo "$STUB_FS_BYTES"; }
got="$(VEGA_MIN_FREE=30G VEGA_MAX_FREE=90G resolve_free_space)"
if [ "$got" = "$((30 * G)) $((90 * G))" ]; then echo "ok: free-space env override"; else
  echo "FAIL: free-space env override -> '$got'" >&2; fails=$((fails + 1)); fi
got="$(VEGA_MIN_FREE=0 resolve_free_space)"
if [ "$got" = "0 0" ]; then echo "ok: free-space explicit opt-out"; else
  echo "FAIL: free-space opt-out -> '$got'" >&2; fails=$((fails + 1)); fi
if VEGA_MIN_FREE=plenty resolve_free_space >/dev/null 2>&1; then
  echo "FAIL: free-space accepted a non-numeric VEGA_MIN_FREE" >&2; fails=$((fails + 1))
else echo "ok: free-space rejects a bad VEGA_MIN_FREE"; fi

# The generated nix.conf must actually carry them, or none of the above matters.
conf="$(nix_conf_contents true)"
conf_has "min-free present" "$conf" "min-free = $((25 * G))"
conf_has "max-free present" "$conf" "max-free = $((60 * G))"
conf="$(VEGA_MIN_FREE=0 nix_conf_contents true)"
conf_has "opt-out writes min-free 0" "$conf" "min-free = 0"
if printf '%s\n' "$conf" | grep -q "max-free"; then
  echo "FAIL: conf opt-out must not set max-free" >&2; fails=$((fails + 1))
else echo "ok: conf opt-out omits max-free"; fi

# The boot path may only use tools the image actually ships. The image has no
# awk (builderRoot in flake.nix: coreutils, gnugrep, gnused, findutils, jq, ...),
# and this script runs before the runner starts, so an out-of-closure command is
# not a degraded feature but an aborted boot under `set -e`: every container
# fails to start. This caught exactly that, in the free-space code below.
for tool in awk gawk mawk perl python python3 bc; do
  # Comments are stripped first: the code below deliberately NAMES awk in a
  # comment explaining why it must not be called.
  if sed 's/#.*//' "$here/entrypoint.sh" | grep -qE "(^|[^[:alnum:]_./-])${tool}[[:space:]]"; then
    echo "FAIL: entrypoint.sh invokes '${tool}', which the builder image does not ship" >&2
    fails=$((fails + 1))
  else
    echo "ok: entrypoint avoids ${tool} (not in the image closure)"
  fi
done

# gib formats the boot announcement without awk.
g_out="$(gib $((25 * 1024 * 1024 * 1024)))"
if [ "$g_out" = "25.0 GiB" ]; then echo "ok: gib formats GiB"; else
  echo "FAIL: gib -> '$g_out' (want '25.0 GiB')" >&2; fails=$((fails + 1)); fi
g_out="$(gib 1610612736)"  # 1.5 GiB
if [ "$g_out" = "1.5 GiB" ]; then echo "ok: gib formats a fraction"; else
  echo "FAIL: gib fraction -> '$g_out' (want '1.5 GiB')" >&2; fails=$((fails + 1)); fi

if [ "$fails" -ne 0 ]; then
  echo "$fails test(s) failed" >&2
  exit 1
fi
echo "all entrypoint sandbox tests passed"
