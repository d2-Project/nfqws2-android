#!/system/bin/sh
# lifecycle hook called early in boot by Magisk, KernelSU, or APatch (before zygote)
umask 077
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR=. ;; esac
case "$MODDIR" in /*) ;; *) MODDIR="$(cd "$MODDIR" 2>/dev/null && pwd)" ;; esac
[ -f "$MODDIR/service.sh" ] || MODDIR=/data/adb/modules/nfqws2-android
. "$MODDIR/lib/common.sh"
load_conf >/dev/null 2>&1

# 1. Clean up stale locks, pidfiles and leftover state from unexpected shutdown/reboot
rm -f "$PIDFILE" "$WD_PIDFILE" "$WN_PIDFILE" "$WL_PIDFILE" "$SK_PIDFILE" \
      "$STATE_DIR/probe.pid" "$STATE_DIR/probe_app_rule" "$STATE_DIR/probe_uid0.pids" "$STATE_DIR/probe_uid0.added" "$STATE_DIR/rollback_armed" \
      "$WL_FILE" "$IDLE_FILE" "$NIGHT_FILE" "$HOME_PAUSED_FILE" "$HOME_OVERRIDE_FILE" \
      "$STATE_DIR/sim_slot" "$STATE_DIR/awk_bin" "$STATE_DIR/conf_ok.sig" 2>/dev/null || true
rm -f "$STATE_DIR"/bench_slot.*.pid "$STATE_DIR"/bench_slot.*.log "$STATE_DIR"/conf_seen.* "$STATE_DIR"/smart_bench "$STATE_DIR"/smart_bench.* \
      "$STATE_DIR"/probe.ck.* "$STATE_DIR"/probe_body.* "$STATE_DIR"/probe.hosts.* "$STATE_DIR"/t16.rate.* "$STATE_DIR"/t16.pads.* \
      "$STATE_DIR"/wl.targets.* "$STATE_DIR"/wl.plan.* "$STATE_DIR"/wl.groups.* \
      "$STATE_DIR"/gv_pool.*.tmp "$STATE_DIR"/gv_watch.*.tmp "$STATE_DIR"/gv_urls.*.tmp "$STATE_DIR"/tg_aff.*.tmp \
      "$STATE_DIR"/raw_tspu.*.tsv.tmp.* "$STATE_DIR"/smart_names.* "$STATE_DIR"/stealth_cap.cache.tmp.* \
      "$STATE_DIR"/uopts.* "$STATE_DIR"/apps_cache.json.tmp.* "$STATE_DIR"/netwatch.fifo 2>/dev/null || true
rm -rf "$STATE_DIR"/dns.* "$STATE_DIR"/probe.quic.* "$STATE_DIR"/wl_b.* "$STATE_DIR"/wl.base.* \
       "$STATE_DIR"/*.lock "$STATE_DIR"/*.lock.reap "$STATE_DIR"/.cap_cache.lock "$FW_RESTORE_DIR"/* 2>/dev/null || true
find "$LISTS_DIR" -maxdepth 1 -name '*.chunk.*' -type f -mmin +30 -exec rm -f {} + 2>/dev/null || true
find "$STATE_DIR/upload" -type f -mmin +30 -exec rm -f {} + 2>/dev/null || true
rm -f /data/local/tmp/nfqws2* 2>/dev/null || true

# 2. Early carrier tethering check bypass
# Set net.tethering.noprovisioning before system_server starts TetheringService
# (tether_dun_required via `settings` is deferred to boot-completed.sh when system_server is up)
if [ "$ENABLE_HOTSPOT" = "1" ]; then
  for r in /data/adb/ksu/bin/resetprop /data/adb/magisk/resetprop /data/adb/ap/bin/resetprop resetprop; do
    if [ -x "$r" ] || command -v "$r" >/dev/null 2>&1; then
      "$r" -n net.tethering.noprovisioning true >/dev/null 2>&1 && break
    fi
  done
fi

# 3. Early stealth hiding mechanisms (SuSFS, KernelSU ksud umount, SELinux context)
apply_stealth_hiding >/dev/null 2>&1 || true

exit 0
