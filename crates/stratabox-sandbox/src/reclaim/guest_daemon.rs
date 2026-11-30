//! In-guest proactive cold file-page reclamation daemon and control CLI generator.

use super::DamonReclaimConfig;

/// Generate the in-guest proactive cold file-page reclamation daemon
/// (`/.stratabox/bin/stratabox-damon-reclaimd`) and control CLI (`/.stratabox/bin/stratabox-damon-ctl`)
/// packed into VM initramfs.
///
/// Inside Firecracker `MicroVm` and QEMU `FullVm` guests, the daemon:
/// 1. Tunes `vm.percpu_pagelist_high_fraction` and `vm.compaction_proactiveness` so freed 4 KiB
///    pages coalesce into Order-9 (`2 MiB`) buddy blocks reported via `virtio-balloon`.
/// 2. Programs `/sys/kernel/mm/damon/admin/kdamonds/0` (`paddr` over `/proc/iomem` `System RAM`
///    with `damos` `action=pageout`) when `CONFIG_DAMON_SYSFS` is present, and coordinates MGLRU
///    (`lru_gen/min_ttl_ms`), `page_idle`, cgroup v2 `memory.reclaim` (`swappiness=0`), and
///    `vm.compact_memory`.
pub fn build_guest_damon_daemon_scripts(cfg: &DamonReclaimConfig) -> (String, String) {
    let min_ttl_ms = (cfg.aggr_us.saturating_mul(cfg.min_age_aggr) / 1_000).max(250);

    let daemon_script = format!(
        r#"#!/bin/busybox sh
# StrataBox in-guest cold file-page reclaimer (DAMON + MGLRU + Order-9 Balloon FPR)
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

STATE_DIR="/run/stratabox-damon"
WORKLOAD_CG="/sys/fs/cgroup/stratabox.workload"
mkdir -p "$STATE_DIR"

# Load optional modular DAMON drivers if present in guest initramfs.
for m in /modules/damon.ko /modules/damon_vaddr.ko /modules/damon_paddr.ko /modules/damon_sysfs.ko /modules/damon_reclaim.ko; do
    [ -f "$m" ] && insmod "$m" 2>/dev/null || true
done

# Tune buddy allocator and compaction so freed 4 KiB file pages merge into Order-9 (2 MiB)
# pageblocks for Linux mm/page_reporting.c -> virtio-balloon Free-Page Reporting.
echo {pcp_frac} > /proc/sys/vm/percpu_pagelist_high_fraction 2>/dev/null || true
echo {compact_pro} > /proc/sys/vm/compaction_proactiveness 2>/dev/null || true
if [ -f /sys/kernel/mm/lru_gen/min_ttl_ms ]; then
    echo {min_ttl_ms} > /sys/kernel/mm/lru_gen/min_ttl_ms 2>/dev/null || true
fi

BACKEND="mglru_cgroup_reclaim"
IOMEM_REGIONS=0
KDAMOND_STATE="unavailable"

# Configure Linux DAMON (/sys/kernel/mm/damon/admin/kdamonds/0) if supported by guest kernel.
KD="/sys/kernel/mm/damon/admin/kdamonds"
if [ -d "$KD" ]; then
    [ -f "$KD/0/state" ] && echo off > "$KD/0/state" 2>/dev/null || true
    if echo 1 > "$KD/nr_kdamonds" 2>/dev/null; then
        echo 1 > "$KD/0/contexts/nr_contexts" 2>/dev/null || true
        OPS="paddr"
        if ! echo paddr > "$KD/0/contexts/0/operations" 2>/dev/null; then
            echo vaddr > "$KD/0/contexts/0/operations" 2>/dev/null || true
            OPS="vaddr"
        fi
        echo {sample_us} > "$KD/0/contexts/0/monitoring_attrs/intervals/sample_us" 2>/dev/null || true
        echo {aggr_us} > "$KD/0/contexts/0/monitoring_attrs/intervals/aggr_us" 2>/dev/null || true
        echo {ops_update_us} > "$KD/0/contexts/0/monitoring_attrs/intervals/ops_update_us" 2>/dev/null || true
        echo 10 > "$KD/0/contexts/0/monitoring_attrs/nr_regions/min" 2>/dev/null || true
        echo 1000 > "$KD/0/contexts/0/monitoring_attrs/nr_regions/max" 2>/dev/null || true
        echo 1 > "$KD/0/contexts/0/targets/nr_targets" 2>/dev/null || true

        if [ "$OPS" = "paddr" ] && [ -r /proc/iomem ]; then
            REGS=""
            CNT=0
            while IFS= read -r line; do
                case "$line" in
                    " "*|"	"*) continue ;;
                    *" : System RAM")
                        rng="${{line%% : *}}"
                        s_hex="0x${{rng%-*}}"
                        e_hex="0x${{rng#*-}}"
                        s_dec=$(( s_hex ))
                        e_dec=$(( e_hex + 1 ))
                        len_dec=$(( e_dec - s_dec ))
                        if [ "$len_dec" -ge 1048576 ]; then
                            REGS="$REGS $s_dec:$e_dec"
                            CNT=$(( CNT + 1 ))
                        fi
                        ;;
                esac
            done < /proc/iomem
            IOMEM_REGIONS="$CNT"
            if [ "$CNT" -gt 0 ]; then
                echo "$CNT" > "$KD/0/contexts/0/targets/0/regions/nr_regions" 2>/dev/null || true
                idx=0
                for pair in $REGS; do
                    echo "${{pair%:*}}" > "$KD/0/contexts/0/targets/0/regions/$idx/start" 2>/dev/null || true
                    echo "${{pair#*:}}" > "$KD/0/contexts/0/targets/0/regions/$idx/end" 2>/dev/null || true
                    idx=$(( idx + 1 ))
                done
            fi
        fi

        echo 1 > "$KD/0/contexts/0/schemes/nr_schemes" 2>/dev/null || true
        SCH="$KD/0/contexts/0/schemes/0"
        echo 4096 > "$SCH/access_pattern/sz/min" 2>/dev/null || true
        echo 1099511627776 > "$SCH/access_pattern/sz/max" 2>/dev/null || true
        echo 0 > "$SCH/access_pattern/nr_accesses/min" 2>/dev/null || true
        echo 0 > "$SCH/access_pattern/nr_accesses/max" 2>/dev/null || true
        echo {min_age_aggr} > "$SCH/access_pattern/age/min" 2>/dev/null || true
        echo 4294967295 > "$SCH/access_pattern/age/max" 2>/dev/null || true
        echo pageout > "$SCH/action" 2>/dev/null || true
        echo {ops_update_us} > "$SCH/apply_interval_us" 2>/dev/null || true
        echo {quota_ms} > "$SCH/quotas/ms" 2>/dev/null || true
        echo {quota_bytes} > "$SCH/quotas/bytes" 2>/dev/null || true
        echo {quota_reset_ms} > "$SCH/quotas/reset_interval_ms" 2>/dev/null || true
        if echo on > "$KD/0/state" 2>/dev/null; then
            KDAMOND_STATE=$(cat "$KD/0/state" 2>/dev/null || echo "on")
            BACKEND="damon_sysfs"
        fi
    fi
elif [ -f /sys/module/damon_reclaim/parameters/enabled ]; then
    echo {aggr_us} > /sys/module/damon_reclaim/parameters/aggr_interval 2>/dev/null || true
    echo $(( {aggr_us} * {min_age_aggr} )) > /sys/module/damon_reclaim/parameters/min_age 2>/dev/null || true
    echo {quota_ms} > /sys/module/damon_reclaim/parameters/quota_ms 2>/dev/null || true
    echo {quota_bytes} > /sys/module/damon_reclaim/parameters/quota_sz 2>/dev/null || true
    echo Y > /sys/module/damon_reclaim/parameters/enabled 2>/dev/null && BACKEND="damon_reclaim_mod" || true
fi

if [ "$IOMEM_REGIONS" -eq 0 ] && [ -r /proc/iomem ]; then
    IOMEM_REGIONS=$(grep -c "^[0-9a-fA-F].* : System RAM$" /proc/iomem 2>/dev/null || echo 0)
fi
if [ "$BACKEND" = "mglru_cgroup_reclaim" ] && [ -e /sys/kernel/mm/page_idle/bitmap ]; then
    BACKEND="mglru_page_idle_reclaim"
fi

PASSES=0
TOTAL_RECLAIMED=0
PREV_DAMOS_BYTES=0
PREV_FILE_BYTES=0
STABLE_TICKS=0

write_status() {{
    CUR_FILE=0
    if [ -r "$WORKLOAD_CG/memory.stat" ]; then
        CUR_FILE=$(awk '/^file / {{print $2}}' "$WORKLOAD_CG/memory.stat" 2>/dev/null || echo 0)
    fi
    PCP_CUR=$(cat /proc/sys/vm/percpu_pagelist_high_fraction 2>/dev/null || echo 0)
    BALLOON_OK=0
    ls /sys/bus/virtio/drivers/virtio_balloon/virtio* >/dev/null 2>&1 && BALLOON_OK=1
    cat > "$STATE_DIR/status.tmp" <<STEOF
backend=$BACKEND
kdamond_state=$KDAMOND_STATE
iomem_regions=$IOMEM_REGIONS
reclaim_passes=$PASSES
reclaimed_bytes=$TOTAL_RECLAIMED
workload_file_bytes=$CUR_FILE
percpu_pagelist_high_fraction=$PCP_CUR
virtio_balloon_bound=$BALLOON_OK
STEOF
    mv -f "$STATE_DIR/status.tmp" "$STATE_DIR/status"
}}

write_status

while true; do
    FORCE_NOW=0
    if [ -f "$STATE_DIR/trigger" ]; then
        rm -f "$STATE_DIR/trigger"
        FORCE_NOW=1
    fi

    DID_FREE=0
    if [ "$BACKEND" = "damon_sysfs" ] && [ -r "$KD/0/contexts/0/schemes/0/stats/sz_applied" ]; then
        KDAMOND_STATE=$(cat "$KD/0/state" 2>/dev/null || echo "off")
        CUR_DAMOS=$(cat "$KD/0/contexts/0/schemes/0/stats/sz_applied" 2>/dev/null || echo 0)
        if [ "$CUR_DAMOS" -gt "$PREV_DAMOS_BYTES" ]; then
            DELTA=$(( CUR_DAMOS - PREV_DAMOS_BYTES ))
            TOTAL_RECLAIMED=$(( TOTAL_RECLAIMED + DELTA ))
            PREV_DAMOS_BYTES="$CUR_DAMOS"
            PASSES=$(( PASSES + 1 ))
            DID_FREE=1
        fi
    fi

    if [ -r "$WORKLOAD_CG/memory.stat" ] && [ -w "$WORKLOAD_CG/memory.reclaim" ]; then
        FILE_B=$(awk '/^file / {{print $2}}' "$WORKLOAD_CG/memory.stat" 2>/dev/null || echo 0)
        if [ "$FORCE_NOW" -eq 1 ] || [ "$FILE_B" -ge {cold_thresh} ]; then
            if [ "$FORCE_NOW" -eq 1 ] || [ "$FILE_B" -le "$PREV_FILE_BYTES" ]; then
                STABLE_TICKS=$(( STABLE_TICKS + 1 ))
            else
                STABLE_TICKS=0
            fi
            if [ "$FORCE_NOW" -eq 1 ] || [ "$STABLE_TICKS" -ge 1 ]; then
                if [ "$FORCE_NOW" -eq 1 ] && [ -f /sys/kernel/mm/lru_gen/min_ttl_ms ]; then
                    SAVED_TTL=$(cat /sys/kernel/mm/lru_gen/min_ttl_ms 2>/dev/null || echo {min_ttl_ms})
                    echo 0 > /sys/kernel/mm/lru_gen/min_ttl_ms 2>/dev/null || true
                    sync
                    echo "$FILE_B swappiness=0" > "$WORKLOAD_CG/memory.reclaim" 2>/dev/null || \
                        echo "$FILE_B" > "$WORKLOAD_CG/memory.reclaim" 2>/dev/null || true
                    echo "$SAVED_TTL" > /sys/kernel/mm/lru_gen/min_ttl_ms 2>/dev/null || true
                else
                    echo "$FILE_B swappiness=0" > "$WORKLOAD_CG/memory.reclaim" 2>/dev/null || \
                        echo "$FILE_B" > "$WORKLOAD_CG/memory.reclaim" 2>/dev/null || true
                fi
                AFTER_B=$(awk '/^file / {{print $2}}' "$WORKLOAD_CG/memory.stat" 2>/dev/null || echo "$FILE_B")
                if [ "$FILE_B" -gt "$AFTER_B" ]; then
                    FREED=$(( FILE_B - AFTER_B ))
                    TOTAL_RECLAIMED=$(( TOTAL_RECLAIMED + FREED ))
                    PASSES=$(( PASSES + 1 ))
                    if [ "$FREED" -ge 2097152 ] || [ "$FORCE_NOW" -eq 1 ]; then
                        DID_FREE=1
                    fi
                fi
                FILE_B="$AFTER_B"
            fi
        else
            STABLE_TICKS=0
        fi
        PREV_FILE_BYTES="$FILE_B"
    fi

    if [ "$DID_FREE" -eq 1 ] || [ "$FORCE_NOW" -eq 1 ]; then
        echo 1 > /proc/sys/vm/stat_refresh 2>/dev/null || true
        echo 1 > /proc/sys/vm/compact_memory 2>/dev/null || true
    fi

    write_status
    sleep {poll_secs}
done
"#,
        pcp_frac = cfg.percpu_pagelist_high_fraction,
        compact_pro = cfg.compaction_proactiveness,
        min_ttl_ms = min_ttl_ms,
        sample_us = cfg.sample_us,
        aggr_us = cfg.aggr_us,
        ops_update_us = cfg.ops_update_us,
        min_age_aggr = cfg.min_age_aggr,
        quota_ms = cfg.quota_ms,
        quota_bytes = cfg.quota_bytes,
        quota_reset_ms = cfg.quota_reset_ms,
        cold_thresh = cfg.cold_file_threshold_bytes,
        poll_secs = cfg.daemon_poll_secs.max(1),
    );

    let ctl_script = r#"#!/bin/busybox sh
set -e
STATE_DIR="/run/stratabox-damon"
cmd="${1:-status}"
case "$cmd" in
    status)
        cat "$STATE_DIR/status" 2>/dev/null || echo "status=initializing"
        ;;
    reclaim-now)
        sync
        touch "$STATE_DIR/trigger"
        i=0
        while [ -f "$STATE_DIR/trigger" ] && [ "$i" -lt 30 ]; do
            sleep 0.1
            i=$(( i + 1 ))
        done
        cat "$STATE_DIR/status" 2>/dev/null || true
        ;;
    *)
        echo "usage: stratabox-damon-ctl [status|reclaim-now]" >&2
        exit 2
        ;;
esac
"#
    .to_string();

    (daemon_script, ctl_script)
}
