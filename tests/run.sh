#!/bin/sh
# Regression suite for the nfqws2-android module and its WebUI
#
#   sh tests/run.sh              # everything
#   sh tests/run.sh --fast       # skip the slow service/rule-set and browser tests
#   sh tests/run.sh --keep       # keep the sandboxes for inspection
#
# Exit status is 0 only when every suite passed
#
# Runtime note: on Windows/Git Bash every process spawn costs a few hundred
# milliseconds, and these suites spawn thousands of them, so a full run takes
# several minutes. On Linux the same suite finishes in seconds

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$HERE/.." && pwd)

FAST=0
for a in "$@"; do
  case "$a" in
    --fast) FAST=1 ;;
    --keep) NFQWS_TEST_KEEP=1 ;;
    -h|--help)
      printf 'usage: sh tests/run.sh [--fast] [--keep]\n'
      exit 0 ;;
    *) printf 'unknown option: %s\n' "$a" >&2; exit 2 ;;
  esac
done
export NFQWS_TEST_KEEP="${NFQWS_TEST_KEEP:-0}"

# tools/ is host-only and must not be tracked
if tracked=$(git -C "$REPO_DIR" ls-files tools 2>/dev/null) && [ -n "$tracked" ]; then
  printf 'tools/ попали под git — их не должно быть в репозитории:\n%s\n' "$tracked" >&2
  printf 'уберите: git rm -r --cached tools\n' >&2
  exit 1
fi

WORK=$(mktemp -d "${NFQWS_TEST_TMP:-/tmp}/nfqws2-run.XXXXXX") || exit 1
cleanup() { find "$WORK" -delete 2>/dev/null; rmdir "$WORK" 2>/dev/null; }
trap 'cleanup' EXIT INT TERM

RESULTS=""
FAILED=0

# Suites run in parallel and their output is printed in order afterwards
#
# Windows/Git Bash the run is bound by process-spawn rate rather than by the CPU:
# a single `sh -c true` costs half a second here. Serial execution left the
# machine mostly idle while paying that over and over, so the wall clock now
# follows the slowest suite instead of the sum
#
# Set NFQWS_TEST_JOBS=1 to force the old serial behaviour
#
# NFQWS_TEST_JOBS when a machine is busy with something else
if [ -n "${NFQWS_TEST_JOBS:-}" ]; then
  JOBS="$NFQWS_TEST_JOBS"
else
  JOBS=$(nproc 2>/dev/null || echo 4)
  [ "$JOBS" -gt 8 ] 2>/dev/null && JOBS=8
fi
PIDS=""
NSUITE=0

_count_words() { echo $#; }

queue_suite() { # <label> <command...>
  NSUITE=$((NSUITE + 1))
  _n="$NSUITE"; _label="$1"; shift
  printf '%s\n' "$_label" > "$WORK/$_n.label"
  if [ "$JOBS" -le 1 ]; then
    if "$@" > "$WORK/$_n.out" 2>&1; then echo 0 > "$WORK/$_n.rc"; else echo 1 > "$WORK/$_n.rc"; fi
    return
  fi
  ( if "$@" > "$WORK/$_n.out" 2>&1; then echo 0 > "$WORK/$_n.rc"; else echo 1 > "$WORK/$_n.rc"; fi ) &
  PIDS="$PIDS $!"
  # Limit concurrent suites, releasing as soon as ANY suite finishes (not FIFO)
  while [ "$(_count_words $PIDS)" -ge "$JOBS" ]; do
    _next=""
    _freed=0
    for _pid in $PIDS; do
      if kill -0 "$_pid" 2>/dev/null; then
        _next="$_next $_pid"
      else
        wait "$_pid" 2>/dev/null || true
        _freed=1
      fi
    done
    PIDS="${_next# }"
    if [ "$_freed" -eq 0 ]; then
      sleep 0.2
    fi
  done
}

queue_skip() { # <label> <reason>
  NSUITE=$((NSUITE + 1))
  printf '%s\n' "$1" > "$WORK/$NSUITE.label"
  printf 'SKIP %s\n' "$2" > "$WORK/$NSUITE.skip"
}

report_suites() {
  _i=1
  while [ "$_i" -le "$NSUITE" ]; do
    _label=$(cat "$WORK/$_i.label" 2>/dev/null)
    printf '\n########## %s\n' "$_label"
    if [ -f "$WORK/$_i.skip" ]; then
      _reason=$(cat "$WORK/$_i.skip")
      printf '   SKIP  %s\n' "$_reason"
      RESULTS="$RESULTS
   SKIP  $_label ($_reason)"
    else
      cat "$WORK/$_i.out" 2>/dev/null
      if [ "$(cat "$WORK/$_i.rc" 2>/dev/null)" = "0" ]; then
        RESULTS="$RESULTS
   PASS  $_label"
      else
        RESULTS="$RESULTS
   FAIL  $_label"
        FAILED=$((FAILED + 1))
      fi
    fi
    _i=$((_i + 1))
  done
}

SHELLS=""
for s in ${NFQWS_TEST_SHELLS:-dash bash}; do
  command -v "$s" >/dev/null 2>&1 && SHELLS="$SHELLS $s"
done
[ -n "$SHELLS" ] || SHELLS=" sh"
if [ -z "${NFQWS_TEST_CTL_SH:-}" ] && command -v dash >/dev/null 2>&1; then
  export NFQWS_TEST_CTL_SH=dash
fi

NODE_BIN="${NFQWS_TEST_NODE:-}"
if [ -z "$NODE_BIN" ]; then
  if command -v node >/dev/null 2>&1; then
    NODE_BIN=node
  else
    for _n in "$HOME"/.workbuddy-ai/binaries/node/versions/*/node.exe; do
      if [ -x "$_n" ]; then NODE_BIN="$_n"; break; fi
    done
  fi
fi

# Playwright is not a dependency of the module; point NODE_PATH at a workspace
# that has it, or the browser suite skips itself
if [ -z "${NODE_PATH:-}" ] && [ -d "$HOME/.workbuddy-ai/binaries/node/workspace/node_modules" ]; then
  if command -v cygpath >/dev/null 2>&1; then
    NODE_PATH=$(cygpath -w "$HOME/.workbuddy-ai/binaries/node/workspace/node_modules")
  else
    NODE_PATH="$HOME/.workbuddy-ai/binaries/node/workspace/node_modules"
  fi
fi
export NODE_PATH="${NODE_PATH:-}"

printf 'nfqws2-android regression suite\n'
printf 'repo:    %s\n' "$REPO_DIR"
printf 'shells: %s\n' "$SHELLS"
printf 'node:   %s\n' "${NODE_BIN:-<not found>}"

# Schedule longest suites first so parallel workers never stall behind a late giant.
if [ "$FAST" = 1 ]; then
  queue_skip "module: service and firewall" "--fast"
  queue_skip "module: strategy bench" "--fast"
else
  queue_suite "module: service and firewall" sh "$HERE/module/test_service.sh"
  # restart-heavy: every serial-path scenario restarts the service per strategy
  queue_suite "module: strategy bench" sh "$HERE/module/test_bench.sh"
fi

queue_suite "module: nfqws2-ctl" sh "$HERE/module/test_ctl.sh"
queue_suite "module: smart mode" sh "$HERE/module/test_smart.sh"

for s in $SHELLS; do
  queue_suite "module: shell library under $s" "$s" "$HERE/module/test_common.sh"
done

queue_suite "module: data integrity" sh "$HERE/module/test_data.sh"
queue_suite "module: packaging" sh "$HERE/module/test_packaging.sh"
queue_suite "module: system theme colours" sh "$HERE/module/test_monet.sh"
queue_suite "module: white lists" sh "$HERE/module/test_whitelist.sh"

if [ -z "$NODE_BIN" ]; then
  queue_skip "webui: static invariants" "node not found"
  queue_skip "webui: app filter" "node not found"
  queue_skip "webui: monet palette" "node not found"
  queue_skip "webui: dpi detector" "node not found"
  queue_skip "webui: export & backup" "node not found"
  queue_skip "webui: memory & leak audit" "node not found"
  queue_skip "webui: ctl contract" "node not found"
  queue_skip "webui: rendered geometry" "node not found"
else
  if [ "$FAST" = 1 ]; then
    queue_skip "webui: rendered geometry" "--fast"
  else
    queue_suite "webui: rendered geometry" "$NODE_BIN" "$HERE/webui/test_layout.js"
  fi
  queue_suite "webui: static invariants" "$NODE_BIN" "$HERE/webui/test_static.js"
  queue_suite "webui: app filter" "$NODE_BIN" "$HERE/webui/test_apps.js"
  queue_suite "webui: monet palette" "$NODE_BIN" "$HERE/webui/test_monet.js"
  queue_suite "webui: dpi detector" "$NODE_BIN" "$HERE/webui/test_dpi.js"
  queue_suite "webui: export & backup" "$NODE_BIN" "$HERE/webui/test_export.js"
  queue_suite "webui: memory & leak audit" "$NODE_BIN" "--expose-gc" "$HERE/webui/test_memory.js"

  # The contract test compares index.html against the real ctl, so collect and
  # assert in a single queued worker instead of blocking the parent shell.
  queue_suite "webui: ctl contract" sh -c '
    sh "$1/lib/dump-ctl.sh" both "$2" >/dev/null 2>&1 || exit 1
    [ -s "$2/json-status.txt" ] || { printf "SKIP  could not collect json-status\n"; exit 0; }
    exec "$3" "$1/webui/test_contract.js" "$2/json-status.txt" "$2/list-strategies.txt"
  ' _ "$HERE" "$WORK" "$NODE_BIN"
fi

wait
report_suites

printf '\n========================================\n'
printf 'summary%s\n' "$RESULTS"
printf '========================================\n'

if [ "$FAILED" -eq 0 ]; then
  printf 'all suites passed\n'
  exit 0
fi
printf '%d suite(s) failed\n' "$FAILED"
exit 1
