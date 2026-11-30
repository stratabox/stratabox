#!/usr/bin/env bash
# StrataBox Production-Safe Host Orphan Resource GC
# Aligned with docs/ops/03-storage-image-lifecycle.md (§3.5.3) & crates/stratabox-storage/src/orphan_gc/
#
# Zero-false-positive Fail-Closed guarantees:
#   1. Cross-mount-namespace safety: scans ALL live `/proc/[0-9]*/mountinfo`, `/sys/block/loop*/loop/backing_file`,
#      and open process `/proc/[0-9]*/{cwd,root,fd/*}` (never just `/proc/self/mountinfo`!).
#   2. Kernel `flock -n -x` probe on `.owner.lock`, `.edge.lock`, and `/var/tmp/stratabox-cgroup-locks/*.lock`.
#   3. Live `firecracker`/`jailer` cmdline + `stratabox-daemon` `pid % 1000` + TAP `fdinfo iff:` verification.
#   4. Symlink refusal (`! -L`) and conservative grace period (`--grace-mins`, default 15) on lockless temp items.
#   5. Supports one-shot mode (systemd timer / cron) AND loop mode (`--interval <secs>` for K8s in-Pod sidecar).
#
# Usage:
#   stratabox-orphan-gc.sh --dry-run [--work-dir /var/lib/stratabox/runtime] [--jailer-base /var/lib/stratabox/store/jl]
#   stratabox-orphan-gc.sh --apply   [--work-dir /var/lib/stratabox/runtime] [--jailer-base /var/lib/stratabox/store/jl] [--grace-mins 15] [--prom-file /path/orphans.prom] [--interval 900]

set -euo pipefail
shopt -s nullglob

MODE="dry-run"
WORK_DIR="${STRATABOX_WORK_DIR:-}"
JAILER_BASE="${STRATABOX_FIRECRACKER_CHROOT_BASE:-/var/lib/stratabox/store/jl}"
GRACE_MINS=15
PROM_FILE=""
INTERVAL_SECS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply)   MODE="apply"; shift ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --jailer-base) JAILER_BASE="$2"; shift 2 ;;
    --grace-mins) GRACE_MINS="$2"; shift 2 ;;
    --prom-file) PROM_FILE="$2"; shift 2 ;;
    --interval) INTERVAL_SECS="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run|--apply] [--work-dir DIR] [--jailer-base DIR] [--grace-mins N] [--prom-file PATH] [--interval SECS]"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] [stratabox-orphan-gc] [%s] %s\n' "$(date -u +%FT%TZ)" "$MODE" "$*"; }

CURRENT_TMP_STATE=""
cleanup_tmp_state() {
  if [[ -n "${CURRENT_TMP_STATE}" && -d "${CURRENT_TMP_STATE}" ]]; then
    rm -rf "${CURRENT_TMP_STATE}"
  fi
  CURRENT_TMP_STATE=""
}
trap cleanup_tmp_state EXIT

run_gc_pass() {
  # Snapshot all live process mountinfo (covering private CLONE_NEWNS namespaces), open paths,
  # command lines, loop backing files, active daemon pid%1000 buckets, and open TAP interfaces.
  local TMP_STATE
  TMP_STATE="$(mktemp -d /run/stratabox-gc-state.XXXXXX 2>/dev/null || mktemp -d /tmp/stratabox-gc-state.XXXXXX)"
  CURRENT_TMP_STATE="${TMP_STATE}"

  local ALL_MOUNTS="${TMP_STATE}/all_mountinfo.txt"
  local ALL_LOOPS="${TMP_STATE}/all_loops.txt"
  local ALL_PROC_PATHS="${TMP_STATE}/all_proc_paths.txt"
  local ALL_CMDLINES="${TMP_STATE}/all_cmdlines.txt"
  local LIVE_DAEMON_PIDS="${TMP_STATE}/daemon_pids.txt"
  local LIVE_DAEMON_MOD1000="${TMP_STATE}/daemon_mod1000.txt"
  local LIVE_TAP_IFFS="${TMP_STATE}/live_tap_iffs.txt"

  : > "$ALL_MOUNTS"
  : > "$ALL_PROC_PATHS"
  : > "$ALL_CMDLINES"
  : > "$LIVE_DAEMON_PIDS"
  : > "$LIVE_DAEMON_MOD1000"
  : > "$LIVE_TAP_IFFS"

  local pdir pid comm
  for pdir in /proc/[0-9]*; do
    pid="${pdir#/proc/}"
    [[ -r "${pdir}/mountinfo" ]] && cat "${pdir}/mountinfo" >> "$ALL_MOUNTS" 2>/dev/null || true
    [[ -r "${pdir}/cmdline" ]] && { tr '\0' ' ' < "${pdir}/cmdline" 2>/dev/null || true; echo; } >> "$ALL_CMDLINES"
    readlink "${pdir}/cwd" "${pdir}/root" "${pdir}"/fd/* >> "$ALL_PROC_PATHS" 2>/dev/null || true
    # Collect live TUN/TAP interface names held by any process (`iff:` in fdinfo)
    grep -h '^iff:' "${pdir}"/fdinfo/* 2>/dev/null | awk '{print $2}' >> "$LIVE_TAP_IFFS" || true

    # Note: Linux /proc/<pid>/comm truncates at TASK_COMM_LEN(16)-1=15 chars ("stratabox-daemon" -> "stratabox-daemo")
    if [[ -r "${pdir}/comm" ]]; then
      comm="$(cat "${pdir}/comm" 2>/dev/null || true)"
      if [[ "$comm" == "stratabox-daemo" || "$comm" == "stratabox" ]]; then
        echo "$pid" >> "$LIVE_DAEMON_PIDS"
        echo "$((10#${pid} % 1000))" >> "$LIVE_DAEMON_MOD1000"
      fi
    fi
  done
  sort -u -o "$LIVE_DAEMON_MOD1000" "$LIVE_DAEMON_MOD1000"
  sort -u -o "$LIVE_TAP_IFFS" "$LIVE_TAP_IFFS"

  : > "$ALL_LOOPS"
  local bf
  for bf in /sys/block/loop*/loop/backing_file; do
    [[ -r "$bf" ]] && cat "$bf" >> "$ALL_LOOPS" 2>/dev/null || true
  done

  path_is_referenced_anywhere() {
    local p="$1"
    local canon
    canon="$(readlink -f "$p" 2>/dev/null || echo "$p")"
    if grep -Fq "$p" "$ALL_MOUNTS" || grep -Fq "$canon" "$ALL_MOUNTS"; then
      return 0
    fi
    if grep -Fq "$p" "$ALL_LOOPS" || grep -Fq "$canon" "$ALL_LOOPS"; then
      return 0
    fi
    if grep -Fq "$p" "$ALL_PROC_PATHS" || grep -Fq "$canon" "$ALL_PROC_PATHS"; then
      return 0
    fi
    return 1
  }

  is_older_than_grace() {
    local p="$1"
    local now mtime age_secs grace_secs
    now="$(date +%s)"
    mtime="$(stat -c %Y "$p" 2>/dev/null || echo "$now")"
    grace_secs=$((GRACE_MINS * 60))
    age_secs=$((now - mtime))
    [[ "$age_secs" -ge "$grace_secs" ]]
  }

  local -A FOUND=(
    [ext4_fallback]=0 [fncall_pool]=0 [fc_workdir]=0 [bootstrap_cache]=0
    [temp_staging]=0 [jailer]=0 [cgroups]=0 [net_veth]=0 [net_tap]=0 [nft_vm_tables]=0
  )
  local -A CLEANED=(
    [ext4_fallback]=0 [fncall_pool]=0 [fc_workdir]=0 [bootstrap_cache]=0
    [temp_staging]=0 [jailer]=0 [cgroups]=0 [net_veth]=0 [net_tap]=0 [nft_vm_tables]=0
  )

  # 1. Owner-locked directories: `/var/tmp/stratabox-storage-ext4-*`, `/tmp/stratabox-fncall-pool-*`,
  #    and `/tmp/stratabox-fc-*` (non-jailer Firecracker workdirs).
  clean_owner_locked_dir() {
    local d="$1" key="$2" label="$3"
    [[ -d "$d" && ! -L "$d" ]] || return 0
    local lock_file="${d}/.owner.lock"
    if [[ -f "$lock_file" && ! -L "$lock_file" ]]; then
      if ! flock -n -x "$lock_file" true 2>/dev/null; then
        return 0  # Live owner holds exclusive flock
      fi
    else
      is_older_than_grace "$d" || return 0
    fi
    if [[ "$key" == "fc_workdir" ]] && grep -Fq "$d" "$ALL_CMDLINES"; then
      return 0  # Referenced by a live firecracker process cmdline
    fi
    path_is_referenced_anywhere "$d" && return 0
    FOUND[$key]=$((FOUND[$key] + 1))
    log "orphan ${label}: $d"
    if [[ "$MODE" == "apply" ]]; then
      if [[ -f "$lock_file" && ! -L "$lock_file" ]]; then
        flock -n -x "$lock_file" rm -rf --one-file-system "$d" && CLEANED[$key]=$((CLEANED[$key] + 1)) || true
      else
        rm -rf --one-file-system "$d" && CLEANED[$key]=$((CLEANED[$key] + 1)) || true
      fi
    fi
  }

  local d
  for d in /var/tmp/stratabox-storage-ext4-*; do
    clean_owner_locked_dir "$d" "ext4_fallback" "ext4 fallback dir"
  done
  for d in /tmp/stratabox-fncall-pool-*; do
    clean_owner_locked_dir "$d" "fncall_pool" "fncall pool dir"
  done
  for d in /tmp/stratabox-fc-*; do
    clean_owner_locked_dir "$d" "fc_workdir" "firecracker workdir"
  done

  # 2. Dead-PID bootstrap base EROFS caches (`/var/tmp/stratabox-bootstrap-base-cache-<pid>.erofs*`)
  local f base pid_part
  for f in /var/tmp/stratabox-bootstrap-base-cache-*.erofs*; do
    [[ -f "$f" && ! -L "$f" ]] || continue
    base="$(basename "$f")"
    pid_part="${base#stratabox-bootstrap-base-cache-}"
    pid_part="${pid_part%%.erofs*}"
    if [[ "$pid_part" =~ ^[0-9]+$ ]] && [[ -d "/proc/${pid_part}" ]]; then
      continue  # Owner process is still alive
    fi
    path_is_referenced_anywhere "$f" && continue
    FOUND[bootstrap_cache]=$((FOUND[bootstrap_cache] + 1))
    log "orphan bootstrap cache: $f"
    if [[ "$MODE" == "apply" ]]; then
      rm -f "$f" && CLEANED[bootstrap_cache]=$((CLEANED[bootstrap_cache] + 1)) || true
    fi
  done

  # 3. Lockless temp staging dirs/files past grace period
  local item
  for item in \
    /var/tmp/stratabox-layer-upload-*.tar \
    /var/tmp/stratabox-oci-import-* \
    /var/tmp/stratabox-compact-* \
    /var/tmp/stratabox-l2-ext4-* \
    /var/tmp/stratabox-node-* \
    /var/tmp/stratabox-cluster-*; do
    [[ -e "$item" && ! -L "$item" ]] || continue
    is_older_than_grace "$item" || continue
    path_is_referenced_anywhere "$item" && continue
    FOUND[temp_staging]=$((FOUND[temp_staging] + 1))
    log "orphan temp staging: $item"
    if [[ "$MODE" == "apply" ]]; then
      rm -rf --one-file-system "$item" && CLEANED[temp_staging]=$((CLEANED[temp_staging] + 1)) || true
    fi
  done

  # 4. Firecracker Jailer residual chroot dirs (scan both configured JAILER_BASE and default /var/tmp/stratabox-jailer)
  local jb jd jid
  local -a jailer_bases=("${JAILER_BASE}")
  if [[ "${JAILER_BASE}" != "/var/tmp/stratabox-jailer" ]]; then
    jailer_bases+=("/var/tmp/stratabox-jailer")
  fi
  for jb in "${jailer_bases[@]}"; do
    [[ -d "${jb}/firecracker" ]] || continue
    for jd in "${jb}/firecracker"/*; do
      [[ -d "$jd" && ! -L "$jd" ]] || continue
      jid="$(basename "$jd")"
      if grep -Fq "$jid" "$ALL_CMDLINES"; then
        continue
      fi
      is_older_than_grace "$jd" || continue
      path_is_referenced_anywhere "$jd" && continue
      FOUND[jailer]=$((FOUND[jailer] + 1))
      log "orphan firecracker jail dir: $jd"
      if [[ "$MODE" == "apply" ]]; then
        rm -rf --one-file-system "$jd" && CLEANED[jailer]=$((CLEANED[jailer] + 1)) || true
      fi
    done
  done

  # 5. Empty, unlocked `/sys/fs/cgroup/stratabox-*` cgroup v2 trees (post-order rmdir, never rm -rf)
  local cg cg_name cg_lock busy sub
  for cg in /sys/fs/cgroup/stratabox-*; do
    [[ -d "$cg" && ! -L "$cg" ]] || continue
    cg_name="$(basename "$cg")"
    cg_lock="/var/tmp/stratabox-cgroup-locks/${cg_name}.lock"
    if [[ -f "$cg_lock" && ! -L "$cg_lock" ]]; then
      if ! flock -n -x "$cg_lock" true 2>/dev/null; then
        continue  # Active CgroupManager holds lock
      fi
    fi
    busy=0
    while IFS= read -r sub; do
      if [[ ! -r "${sub}/cgroup.procs" ]] || [[ -s "${sub}/cgroup.procs" ]]; then
        busy=1; break
      fi
      if [[ -r "${sub}/cgroup.events" ]] && ! grep -qx 'populated 0' "${sub}/cgroup.events" 2>/dev/null; then
        busy=1; break
      fi
    done < <(find "$cg" -depth -type d 2>/dev/null)
    [[ "$busy" -eq 0 ]] || continue

    FOUND[cgroups]=$((FOUND[cgroups] + 1))
    log "orphan empty cgroup tree: $cg"
    if [[ "$MODE" == "apply" ]]; then
      if find "$cg" -depth -type d -exec rmdir {} + 2>/dev/null; then
        CLEANED[cgroups]=$((CLEANED[cgroups] + 1))
        [[ -f "$cg_lock" && ! -L "$cg_lock" ]] && rm -f "$cg_lock" || true
      fi
    fi
  done

  # 6. Residual host Container veth (`dv<pid%1000>_<seq>`) & VM TAP (`dt<pid%1000>_<seq>`)
  local ifname mod carrier
  while IFS= read -r ifname; do
    [[ -n "$ifname" ]] || continue
    if [[ "$ifname" =~ ^dv([0-9]+)_[0-9]+$ ]]; then
      mod="${BASH_REMATCH[1]}"
      grep -qx "$mod" "$LIVE_DAEMON_MOD1000" && continue
      carrier="$(cat "/sys/class/net/${ifname}/carrier" 2>/dev/null || echo 0)"
      [[ "$carrier" == "1" ]] && continue
      FOUND[net_veth]=$((FOUND[net_veth] + 1))
      log "orphan host veth: $ifname"
      if [[ "$MODE" == "apply" ]]; then
        ip link del "$ifname" 2>/dev/null && CLEANED[net_veth]=$((CLEANED[net_veth] + 1)) || true
      fi
    elif [[ "$ifname" =~ ^dt([0-9]+)_[0-9]+$ ]]; then
      mod="${BASH_REMATCH[1]}"
      # Paused MicroVMs retain their TAP until stop(), so never delete while matching daemon is live!
      grep -qx "$mod" "$LIVE_DAEMON_MOD1000" && continue
      grep -qx "$ifname" "$LIVE_TAP_IFFS" && continue
      FOUND[net_tap]=$((FOUND[net_tap] + 1))
      log "orphan host VM tap: $ifname"
      if [[ "$MODE" == "apply" ]]; then
        ip link del "$ifname" 2>/dev/null && CLEANED[net_tap]=$((CLEANED[net_tap] + 1)) || true
        nft delete table inet "stratabox_vm_${ifname}" 2>/dev/null || true
      fi
    fi
  done < <(ls -1 /sys/class/net 2>/dev/null || true)

  # 7. Residual VM nftables tables (`inet stratabox_vm_dt*`) whose TAP is gone and daemon is dead
  local tbl tap_if
  if command -v nft >/dev/null 2>&1; then
    while IFS= read -r tbl; do
      [[ "$tbl" =~ ^stratabox_vm_(dt([0-9]+)_[0-9]+)$ ]] || continue
      tap_if="${BASH_REMATCH[1]}"
      mod="${BASH_REMATCH[2]}"
      [[ -e "/sys/class/net/${tap_if}" ]] && continue
      grep -qx "$mod" "$LIVE_DAEMON_MOD1000" && continue
      FOUND[nft_vm_tables]=$((FOUND[nft_vm_tables] + 1))
      log "orphan VM nftables table: inet $tbl"
      if [[ "$MODE" == "apply" ]]; then
        nft delete table inet "$tbl" 2>/dev/null && CLEANED[nft_vm_tables]=$((CLEANED[nft_vm_tables] + 1)) || true
      fi
    done < <(nft list tables inet 2>/dev/null | awk '{print $3}')
  fi

  # 8. Post-crash fixed `--work-dir` residue (ONLY when zero stratabox daemons are live AND .edge.lock is free)
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" && ! -s "$LIVE_DAEMON_PIDS" ]]; then
    local edge_lock="${WORK_DIR}/.edge.lock"
    local lock_free=1
    if [[ -f "$edge_lock" && ! -L "$edge_lock" ]]; then
      if ! flock -n -x "$edge_lock" true 2>/dev/null; then
        lock_free=0
      fi
    fi
    if [[ "$lock_free" -eq 1 ]]; then
      local stale_sbx
      for stale_sbx in "${WORK_DIR}/storage/mounts/sandboxes"/* "${WORK_DIR}/runtime"/stratabox-*; do
        [[ -e "$stale_sbx" && ! -L "$stale_sbx" ]] || continue
        path_is_referenced_anywhere "$stale_sbx" && continue
        FOUND[temp_staging]=$((FOUND[temp_staging] + 1))
        log "post-crash work_dir orphan (no daemon running): $stale_sbx"
        if [[ "$MODE" == "apply" ]]; then
          rm -rf --one-file-system "$stale_sbx" && CLEANED[temp_staging]=$((CLEANED[temp_staging] + 1)) || true
        fi
      done
    fi
  fi

  # Optional Prometheus node_exporter textfile output (atomic rename)
  if [[ -n "$PROM_FILE" ]]; then
    mkdir -p "$(dirname "$PROM_FILE")"
    local tmp_prom="${PROM_FILE}.tmp.$$" k
    {
      echo "# HELP stratabox_orphan_resources_found Orphan host resources detected in last GC scan"
      echo "# TYPE stratabox_orphan_resources_found gauge"
      for k in "${!FOUND[@]}"; do
        echo "stratabox_orphan_resources_found{kind=\"${k}\"} ${FOUND[$k]}"
      done
      echo "# HELP stratabox_orphan_resources_cleaned Orphan host resources cleaned in last GC run"
      echo "# TYPE stratabox_orphan_resources_cleaned gauge"
      for k in "${!CLEANED[@]}"; do
        echo "stratabox_orphan_resources_cleaned{kind=\"${k}\"} ${CLEANED[$k]}"
      done
      echo "# HELP stratabox_orphan_gc_last_run_timestamp_seconds Unix timestamp of last orphan GC run"
      echo "# TYPE stratabox_orphan_gc_last_run_timestamp_seconds gauge"
      echo "stratabox_orphan_gc_last_run_timestamp_seconds $(date +%s)"
    } > "$tmp_prom"
    mv -f "$tmp_prom" "$PROM_FILE"
  fi

  log "summary found=(ext4=${FOUND[ext4_fallback]} fncall=${FOUND[fncall_pool]} fc=${FOUND[fc_workdir]} boot=${FOUND[bootstrap_cache]} tmp=${FOUND[temp_staging]} jailer=${FOUND[jailer]} cg=${FOUND[cgroups]} veth=${FOUND[net_veth]} tap=${FOUND[net_tap]} nft=${FOUND[nft_vm_tables]}) cleaned=(ext4=${CLEANED[ext4_fallback]} fncall=${CLEANED[fncall_pool]} fc=${CLEANED[fc_workdir]} boot=${CLEANED[bootstrap_cache]} tmp=${CLEANED[temp_staging]} jailer=${CLEANED[jailer]} cg=${CLEANED[cgroups]} veth=${CLEANED[net_veth]} tap=${CLEANED[net_tap]} nft=${CLEANED[nft_vm_tables]})"
  cleanup_tmp_state
}

if [[ "${INTERVAL_SECS}" =~ ^[0-9]+$ ]] && [[ "${INTERVAL_SECS}" -gt 0 ]]; then
  trap 'log "received termination signal, exiting loop"; exit 0' TERM INT
  log "starting periodic orphan GC sidecar loop (interval=${INTERVAL_SECS}s, jailer_base=${JAILER_BASE})"
  while true; do
    run_gc_pass || log "WARNING: gc pass returned non-zero status"
    sleep "${INTERVAL_SECS}" &
    wait $! || true
  done
else
  run_gc_pass
fi
