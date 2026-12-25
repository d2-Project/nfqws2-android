#!/system/bin/sh
# lib/ctl/status.sh — status
# Human-readable status output and machine-readable JSON status snapshots.
#
# Part of nfqws2-ctl: sourced from bin/nfqws2-ctl, nothing here runs on its own.

cmd_json_status() {
  local run=false
  local pid=""
  local uptime=0
  local upms=0
  local cs
  local st
  local d
  if is_running; then
    run=true
    pid=$(cat "$PIDFILE" 2>/dev/null)
    # Monotonic boot clock (/proc/uptime): immune to clock steps/timezone changes.
    # Fallback to date on older service runs.
    st=$(cat "$STATE_DIR/started_cs" 2>/dev/null); cs=$(uptime_cs)
    case "$st" in
      ''|*[!0-9]*) ;;
      *)
        case "$cs" in
          ''|*[!0-9]*) ;;
          *)
            while case "$st" in 0?*) st="${st#0}" ;; *) false ;; esac; do :; done
            while case "$cs" in 0?*) cs="${cs#0}" ;; *) false ;; esac; do :; done
            d=$(( cs - st ))
            [ "$d" -lt 0 ] && d=0
            upms=$(( d * 10 ))
            uptime=$(( d / 100 ))
            ;;
        esac
        ;;
    esac
    if [ "$upms" = 0 ] && [ -f "$STATE_DIR/started_at" ]; then
      local now
      now=$(date +%s)
      st=$(cat "$STATE_DIR/started_at" 2>/dev/null)
      case "$st" in
        ''|*[!0-9]*) uptime=0; upms=0 ;;
        *)
          case "$now" in
            ''|*[!0-9]*) uptime=0; upms=0 ;;
            *)
              while case "$st" in 0?*) st="${st#0}" ;; *) false ;; esac; do :; done
              while case "$now" in 0?*) now="${now#0}" ;; *) false ;; esac; do :; done
              d=$(( now - st ))
              [ "$d" -lt 0 ] && d=0
              upms=$(( d * 1000 ))
              uptime="$d"
              ;;
          esac
          ;;
      esac
    fi
  fi
  # Return only fields read by WebUI; strategy diagnostics handled via separate endpoints.
  local ver=""
  local cur_strat=""
  local paused=""
  local pending=""
  local f
  local override=""
  local _ml
  while IFS= read -r _ml; do
    case "$_ml" in version=*) ver="${_ml#version=}"; break ;; esac
  done < "$MODDIR/module.prop" 2>/dev/null
  if [ -f "$HOME_PAUSED_FILE" ]; then
    paused=$(cat "$HOME_PAUSED_FILE" 2>/dev/null)
  fi
  [ -f "$HOME_OVERRIDE_FILE" ] && IFS= read -r override < "$HOME_OVERRIDE_FILE"
  if [ -d "$LISTS_PENDING_DIR" ]; then
    for f in "$LISTS_PENDING_DIR"/*.list; do
      [ -e "$f" ] || continue
      f="${f##*/}"; pending="$pending${pending:+,}${f%.list}"
    done
  fi
  cur_strat=$(get_current_strategy)
  local qdrop=0 nf_q="${PROC_NET_ROOT:-/proc/net}/netfilter/nfnetlink_queue"
  if [ -r "$nf_q" ]; then
    qdrop=$(awk -v q="$NFQUEUE_NUM" '$1 == q { print $6 + $7; f = 1; exit } END { if (!f) print 0 }' "$nf_q" 2>/dev/null)
  fi
  local appn
  local cnt_user
  local cnt_auto
  local cnt_excl
  local cnt_ipset
  local cnt_ipset_excl
  local cnt_apps
  local cnt_probe
  local v
  appn=$(app_uid_count 2>/dev/null)
  set -- $(list_counts "$LISTS_DIR/user.list" "$LISTS_DIR/auto.list" "$LISTS_DIR/exclude.list" \
                      "$LISTS_DIR/ipset.list" "$LISTS_DIR/ipset_exclude.list" "$CONFDIR/apps.list" \
                      "$LISTS_DIR/probe_hosts.list")
  cnt_user="$1" cnt_auto="$2" cnt_excl="$3" cnt_ipset="$4" cnt_ipset_excl="$5" cnt_apps="$6" cnt_probe="$7"
  local has_rb
  if [ -f "$SNAPSHOT_DIR/nfqws2.conf" ]; then has_rb=1; else has_rb=0; fi
  local strat_ok=0
  local strat_err=0
  if [ -s "$STATE_DIR/strat_stat" ]; then
    local skey
    case "$cur_strat" in
      *[!A-Za-z0-9._-]*) skey=$(printf '%s' "$cur_strat" | sed 's/[^A-Za-z0-9._-]/_/g') ;;
      *) skey="$cur_strat" ;;
    esac
    set -- $(awk -F'\t' -v k="$skey" '$1 == k { print $2, $3; exit }' "$STATE_DIR/strat_stat" 2>/dev/null)
    strat_ok=${1:-0}
    strat_err=${2:-0}
  fi
  local stealth_cap=""
  local stealth_mode="none"
  local stealth_detail=""
  local _sc_cache="$STATE_DIR/stealth_cap.cache"
  local _sc_key="${SUSFS_BIN:-}:${KSUD_BIN:-}"
  local _sc_now
  _sc_now=$(uptime_cs)
  case "$_sc_now" in ''|*[!0-9]*) _sc_now=0 ;; *) _sc_now=$(( _sc_now / 100 )) ;; esac
  if [ -f "$_sc_cache" ]; then
    local _sc_ts _sc_k _sc_val
    IFS='|' read -r _sc_ts _sc_k _sc_val < "$_sc_cache" 2>/dev/null
    case "$_sc_ts" in ''|*[!0-9]*) _sc_ts=0 ;; esac
    if [ "$_sc_k" = "$_sc_key" ] && [ $(( _sc_now - _sc_ts )) -lt 60 ] && [ "$(( _sc_now - _sc_ts ))" -ge 0 ]; then
      stealth_cap="$_sc_val"
    fi
  fi
  if [ -z "$stealth_cap" ]; then
    command -v detect_stealth_capabilities >/dev/null 2>&1 || . "$MODDIR/lib/system.sh"
    stealth_cap=$(detect_stealth_capabilities 2>/dev/null)
    if printf '%s|%s|%s\n' "$_sc_now" "$_sc_key" "$stealth_cap" > "$_sc_cache.tmp.$$" 2>/dev/null; then
      if ! mv -f "$_sc_cache.tmp.$$" "$_sc_cache" 2>/dev/null; then
        rm -f "$_sc_cache.tmp.$$"
      fi
    else
      rm -f "$_sc_cache.tmp.$$"
    fi
  fi
  case "$stealth_cap" in
    susfs:*)
      stealth_mode="susfs"
      stealth_detail="${stealth_cap#susfs:}"
      ;;
    ksud_umount)
      stealth_mode="ksud"
      stealth_detail="/data/adb/ksud"
      ;;
    denylist:*)
      stealth_mode="denylist"
      stealth_detail="${stealth_cap#denylist:}"
      ;;
    *)
      stealth_mode="none"
      stealth_detail=""
      ;;
  esac
  local cur_mode limiter="" _smart=0
  cur_mode=$(current_mode)
  [ -f "$STATE_DIR/limiter" ] && IFS= read -r limiter < "$STATE_DIR/limiter" 2>/dev/null
  if smart_active; then _smart=1; fi
  _json_clean_var cur_strat "$cur_strat"
  _json_clean_var ver "$ver"
  _json_clean_var cur_mode "$cur_mode"
  _json_clean_var limiter "$limiter"
  local app_mode_j
  _json_clean_var app_mode_j "$APP_MODE"
  _json_clean_var paused "$paused"
  _json_clean_var override "$override"
  _json_clean_var pending "$pending"
  _json_clean_var stealth_mode "$stealth_mode"
  _json_clean_var stealth_detail "$stealth_detail"
# Verify every field is numeric to prevent invalid JSON from breaking WebUI
  for v in appn cnt_user cnt_auto cnt_excl cnt_ipset cnt_ipset_excl cnt_apps cnt_probe uptime upms qdrop strat_ok strat_err \
           PKT_LIMIT_OUT PKT_LIMIT_IN BLOCK_QUIC AUTOSTART WATCHDOG IPV6_ENABLED LOG_LEVEL NFQUEUE_NUM WAKELOCK HOME_WIFI ENABLE_HOTSPOT NET_STRATEGY VPN_PAUSE META_QUIC_REJECT CALLS_BYPASS TCP_MSS_CLAMP WL_PAUSE has_rb; do
    eval "case \"\${$v}\" in ''|*[!0-9]*) $v=0 ;; esac"
  done

  printf '{"running":%s,"pid":"%s","uptime":%s,"uptime_ms":%s,"strategy":"%s","version":"%s","mode":"%s",\n"limiter":"%s","pkt_limit_out":%s,"pkt_limit_in":%s,"block_quic":%s,"app_mode":"%s","autostart":%s,"watchdog":%s,"wakelock_on":%s,\n"ipv6":%s,"log_level":%s,"qdrop":%s,"queue":%s,"app_uids":%s,\n"home_wifi":%s,"enable_hotspot":%s,"net_strategy":%s,"vpn_pause":%s,"wl_pause":%s,"meta_quic":%s,"calls_bypass":%s,"tcp_mss_clamp":%s,"smart":%s,"paused":"%s","home_override":"%s","pending":"%s",\n"has_rollback":%s,"stealth":{"mode":"%s","detail":"%s"},\n"counts":{"user":%s,"auto":%s,"exclude":%s,"ipset":%s,"ipset_exclude":%s,"apps":%s,"probe_hosts":%s},\n"conn":{"ok":%s,"err":%s}}\n' \
    "$run" "$pid" "$uptime" "$upms" "$cur_strat" "$ver" "$cur_mode" \
    "$limiter" "$PKT_LIMIT_OUT" "$PKT_LIMIT_IN" "$BLOCK_QUIC" "$app_mode_j" "$AUTOSTART" "$WATCHDOG" "$WAKELOCK" \
    "$IPV6_ENABLED" "$LOG_LEVEL" "$qdrop" "$NFQUEUE_NUM" "$appn" \
    "$HOME_WIFI" "$ENABLE_HOTSPOT" "$NET_STRATEGY" "$VPN_PAUSE" "$WL_PAUSE" "$META_QUIC_REJECT" "$CALLS_BYPASS" "$TCP_MSS_CLAMP" "$_smart" "$paused" "$override" "$pending" \
    "$has_rb" "$stealth_mode" "$stealth_detail" \
    "$cnt_user" "$cnt_auto" "$cnt_excl" "$cnt_ipset" "$cnt_ipset_excl" "$cnt_apps" "$cnt_probe" \
    "$strat_ok" "$strat_err"
}

cmd_status() {
  local st_run=0
  local st_pid=""
  local c_user c_auto c_excl c_ipset
  if is_running; then
    st_run=1
    st_pid=$(cat "$PIDFILE" 2>/dev/null)
    echo "Служба NFQWS2 запущена (PID $st_pid)"
  else
    echo "Служба NFQWS2 остановлена"
  fi
  echo "Режим: $(current_mode) | Пресет: $(get_current_strategy) | QUIC-блок: $BLOCK_QUIC | Приложения: $APP_MODE"
  set -- $(list_counts "$LISTS_DIR/user.list" "$LISTS_DIR/auto.list" "$LISTS_DIR/exclude.list" "$LISTS_DIR/ipset.list")
  c_user="${1:-0}" c_auto="${2:-0}" c_excl="${3:-0}" c_ipset="${4:-0}"
  echo "user=$c_user auto=$c_auto exclude=$c_excl ipset=$c_ipset"
  if [ "$st_run" = "1" ]; then
    if firewall_ok; then echo "Правила iptables: активны"; else echo "Правила iptables: ОТСУТСТВУЮТ"; fi
  fi
}
