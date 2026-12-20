#!/system/bin/sh
# lib/ctl/xray.sh — xray
# X-Ray of one request: what nfqws2 did with it, read from the debug log,
# plus NFQUEUE counters. Works on LOG_LEVEL=1 (--debug=@nfqws2-debug.log);
# without an active debug log there is nothing to read and the caller is told
# which switch to flip instead of getting an empty report.
#
# Part of nfqws2-ctl: sourced from bin/nfqws2-ctl, nothing here runs on its own.

_xray_log_file() { printf '%s/nfqws2-debug.log' "$LOG_DIR"; }

# 0 when the running process was started with the debug log target. The config
# may already say LOG_LEVEL=1 while the process still writes to nfqws2.log:
# the target is fixed at startup and only a restart changes it.
_xray_debug_active() {
  [ -s "$ARGS_FILE" ] || return 1
  grep -qF -- "--debug=@$LOG_DIR/nfqws2-debug.log" "$ARGS_FILE" 2>/dev/null
}

_xray_file_size() { # <file> -> bytes or 0
  local s=""
  [ -f "$1" ] && s=$(wc -c < "$1" 2>/dev/null | tr -d ' ')
  case "$s" in ''|*[!0-9]*) s=0 ;; esac
  printf '%s' "$s"
}

# "<pkts> <bytes> <drops>" for the whole module: every NFQUEUE target line in
# the mangle table counts packets that reached nfqws2, and drops come from the
# queue entry the same way cmd_json_status reads them.
_xray_counters() {
  local p=0 b=0 d=0 cmd out x y
  local qn="$NFQUEUE_NUM"
  local nf_q="${PROC_NET_ROOT:-/proc/net}/netfilter/nfnetlink_queue"
  if is_running; then
    for cmd in iptables ip6tables; do
      [ "$cmd" = ip6tables ] && [ "${IPV6_ENABLED:-1}" = "0" ] && continue
      command -v "$cmd" >/dev/null 2>&1 || continue
      out=$($cmd -w -t mangle -L -v -n -x 2>/dev/null | awk '
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 == "NFQUEUE" { p += $1; b += $2 }
        END { printf "%d %d", p + 0, b + 0 }')
      set -- $out
      x="${1:-0}" y="${2:-0}"
      case "$x" in ''|*[!0-9]*) x=0 ;; esac
      case "$y" in ''|*[!0-9]*) y=0 ;; esac
      p=$((p + x))
      b=$((b + y))
    done
    if [ -r "$nf_q" ]; then
      d=$(awk -v q="$qn" '$1 == q { print $6 + $7; f = 1; exit } END { if (!f) print 0 }' "$nf_q" 2>/dev/null)
    fi
  fi
  case "$d" in ''|*[!0-9]*) d=0 ;; esac
  printf '%s %s %s\n' "$p" "$b" "$d"
}

_xray_state_line() {
  local running=0 log_level=0 debug_active=0 p=0 b=0 d=0 size=0
  is_running && running=1
  case "$LOG_LEVEL" in 1) log_level=1 ;; esac
  if [ "$running" = 1 ] && _xray_debug_active; then debug_active=1; fi
  if [ "$running" = 1 ]; then
    set -- $(_xray_counters)
    p="${1:-0}" b="${2:-0}" d="${3:-0}"
  fi
  size=$(_xray_file_size "$(_xray_log_file)")
  printf 'XRAY_STATE\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$running" "$log_level" "$debug_active" "$NFQUEUE_NUM" "$p" "$b" "$d" "$size"
}

cmd_xray_state() {
  _xray_state_line
}

# Debug log lines of one request -> XRAY_EVENT rows (kind, text) and one
# XRAY_COUNTS row. Only the lines a probe cares about are matched: packet
# hexdumps and desync internals stay in the log.
_xray_parse_events() {
  awk '
    BEGIN { q = sprintf("%c", 39); emitted = 0 }
    function emit(kind, text,   key) {
      if (emitted >= 60) return
      key = kind "\t" text
      if (key in seen) return
      seen[key] = 1
      emitted++
      printf "XRAY_EVENT\t%s\t%s\n", kind, text
    }
    {
      line = $0
      sub(/\r$/, "", line)
      if (line == "") next

      if (line ~ /^packet: id=[0-9]+ pass modified/ || line ~ /^packet: id=[0-9]+ reinject modified/) { modified++; next }
      if (line ~ /^packet: id=[0-9]+ pass unmodified/ || line ~ /^packet: id=[0-9]+ reinject unmodified/) { unmodified++; next }
      if (line ~ /^packet: id=[0-9]+ drop/) { dropped++; next }

      if (line ~ /^desync profile not found/) { emit("warn", line); next }
      if (line ~ /^(desync profile|using cached desync profile) [0-9]+ \(.*\)/) {
        name = line
        sub(/^.* [0-9]+ \(/, "", name)
        sub(/\).*/, "", name)
        emit("profile", name)
        next
      }
      if (index(line, "hostname=") > 0) {
        h = substr(line, index(line, "hostname=") + 9)
        sub(/[ \t].*$/, "", h)
        if (substr(h, 1, 1) == q) h = substr(h, 2)
        if (length(h) > 0 && substr(h, length(h), 1) == q) h = substr(h, 1, length(h) - 1)
        if (h != "" && h != "-") emit("host", h)
        next
      }
      if (line ~ /^hostname cached \(is_ip=[0-9]+\): /) {
        h = line
        sub(/^hostname cached \(is_ip=[0-9]+\): /, "", h)
        if (h != "") emit("host", h)
        next
      }
      if (line ~ /^got cached ttl [0-9]+/) {
        t = line
        sub(/^got cached ttl /, "", t)
        emit("ttl", "TTL " t)
        next
      }
      if (line ~ /^retrans threshold reached : /) {
        t = line
        sub(/^retrans threshold reached : /, "", t)
        emit("retrans", t)
        next
      }
      if (line ~ /^rawsend repeats=/) {
        t = line
        sub(/^rawsend /, "", t)
        sub(/ ifout=.*$/, "", t)
        emit("raw", t)
        next
      }
      if (line ~ /^rawsend_dissect repeats=/) {
        t = line
        sub(/^rawsend_dissect /, "", t)
        sub(/ ifout=.*$/, "", t)
        if (t ~ /badsum=[1-9]/) emit("badsum", t)
        else emit("raw", t)
        next
      }
      if (line ~ /^LUA: /) {
        msg = substr(line, 6)
        if (msg ~ /^fake: /) {
          t = substr(msg, 7)
          if (index(t, "not found") > 0 || index(t, "not acting") > 0) next
          hx = t
          sub(/[ \t].*$/, "", hx)
          if (hx ~ /^[0-9a-fA-F]+$/) {
            n = length(hx) / 2
            if (t ~ /\.\.\./) emit("fake", "len>=" n)
            else emit("fake", "len=" n)
          } else {
            emit("fake", substr(t, 1, 40))
          }
          next
        }
        if (msg ~ /sending fake #[0-9]+ TTL=[0-9]+/) {
          if (match(msg, /sending fake #[0-9]+ TTL=[0-9]+/)) {
            s = substr(msg, RSTART, RLENGTH)
            sub(/^sending fake /, "", s)
            rest = substr(msg, RSTART + RLENGTH)
            if (match(rest, /^ len=[0-9]+/)) s = s substr(rest, 1, RLENGTH)
            emit("fake", s)
          }
          next
        }
        if (msg ~ /(sending part|sending fake part|sending fake host part|sending before_host|sending REAL host|sending FAKE host|sending real host|sending after_host|sending trailing fake|sending ip fragment)/) {
          t = msg
          i = index(t, " : ")
          if (i > 0) t = substr(t, 1, i - 1)
          emit("split", t)
          next
        }
        if (index(msg, "apply_fooling: calling ") == 1) {
          t = substr(msg, 24)
          if (substr(t, 1, 1) == q) t = substr(t, 2)
          if (length(t) > 0 && substr(t, length(t), 1) == q) t = substr(t, 1, length(t) - 1)
          emit("fool", t)
          next
        }
        if (msg ~ /^apply_fooling: (discovered|using cached) autottl /) {
          t = msg
          sub(/^apply_fooling: /, "", t)
          emit("ttl", t)
          next
        }
        if (msg ~ /^apply_fooling: (could not discover autottl|cannot apply autottl|timestamp tcp option not present|md5 option already present)/) {
          emit("warn", msg)
          next
        }
        if (msg ~ /^http_aggressive: detected Host: /) {
          h = msg
          sub(/^http_aggressive: detected Host: /, "", h)
          emit("host", h)
          next
        }
        if (msg ~ /no valid TLS blobs|no valid split positions|blob .* not found/) {
          emit("warn", msg)
          next
        }
        next
      }
      next
    }
    END { printf "XRAY_COUNTS\t%d\t%d\t%d\n", modified + 0, unmodified + 0, dropped + 0 }
  '
}

_xray_normalize_domain() { # <input> -> host or empty
  local d
  d=$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's#^[a-z][a-z0-9+.-]*://##; s#/.*##; s#:.*##')
  case "$d" in
    ''|*[!a-z0-9.-]*|-*|*..*|*.) return 0 ;;
  esac
  printf '%s' "$d"
}

cmd_xray_events() { # [offset]
  local off="${1:-0}"
  local f
  f=$(_xray_log_file)
  case "$off" in ''|*[!0-9]*) off=0 ;; esac
  _xray_state_line
  local size
  size=$(_xray_file_size "$f")
  if [ "$size" -lt "$off" ]; then off="$size"; fi
  if [ "$size" -gt "$off" ]; then
    tail -c +$((off + 1)) "$f" 2>/dev/null | _xray_parse_events
  else
    printf 'XRAY_COUNTS\t0\t0\t0\n'
  fi
  printf 'XRAY_EVENTS\t%s\n' "$size"
}

cmd_xray_pulse() { # [domain]
  local domain
  domain=$(_xray_normalize_domain "${1:-youtube.com}")
  _xray_state_line
  if ! is_running; then
    printf 'XRAY_PULSE\tstopped\t%s\n' "$(M 'Служба остановлена — импульс недоступен' 'Service is stopped — no pulse possible')"
    return 0
  fi
  if ! _xray_debug_active; then
    if [ "$LOG_LEVEL" = "1" ]; then
      printf 'XRAY_PULSE\trestart\t%s\n' "$(M 'Отладка включена в конфиге, но служба запущена без неё — перезапустите службу' 'Debug is on in the config but the running service lacks it — restart the service')"
    else
      printf 'XRAY_PULSE\toff\t%s\n' "$(M 'Подробный журнал выключен — включите отладку и перезапустите службу' 'Verbose log is off — enable debug and restart the service')"
    fi
    return 0
  fi
  if [ -z "$domain" ]; then
    printf 'XRAY_PULSE\terror\t%s\n' "$(M 'Некорректный домен' 'Invalid domain')"
    return 0
  fi
  local tool kind bin
  tool=$(probe_tool); kind="${tool%% *}"; bin="${tool#* }"
  if [ "$kind" = "none" ]; then
    printf 'XRAY_PULSE\tno_probe\t%s\n' "$(M 'Нет curl или wget для импульса' 'No curl or wget for a pulse')"
    return 0
  fi
  local f off size p0 b0 d0 p1 b1 d1 verdict
  f=$(_xray_log_file)
  off=$(_xray_file_size "$f")
  set -- $(_xray_counters); p0="${1:-0}" b0="${2:-0}" d0="${3:-0}"
  verdict=$(PROBE_MAX_TIME=5 PROBE_CONN_TIMEOUT=4 probe_attempt "$kind" "$bin" "$domain" 3)
  printf 'XRAY_TRIGGER\t%s\t%s\t%s\n' "${verdict%% *}" "${verdict#* }" "$domain"
  sleep 1
  size=$(_xray_file_size "$f")
  if [ "$size" -lt "$off" ]; then off=0; fi
  if [ "$size" -gt "$off" ]; then
    tail -c +$((off + 1)) "$f" 2>/dev/null | _xray_parse_events
  else
    printf 'XRAY_COUNTS\t0\t0\t0\n'
  fi
  set -- $(_xray_counters); p1="${1:-0}" b1="${2:-0}" d1="${3:-0}"
  printf 'XRAY_DELTA\t%s\t%s\t%s\n' "$((p1 - p0))" "$((b1 - b0))" "$((d1 - d0))"
  printf 'XRAY_EVENTS\t%s\n' "$size"
  printf 'XRAY_PULSE\tok\t%s\n' "$domain"
}

cmd_xray() {
  case "${1:-state}" in
    state) cmd_xray_state ;;
    pulse) cmd_xray_pulse "${2:-}" ;;
    events) cmd_xray_events "${2:-0}" ;;
    *) echo "xray state|pulse|events" >&2; return 1 ;;
  esac
}
