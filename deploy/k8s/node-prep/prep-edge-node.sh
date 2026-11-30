#!/usr/bin/env bash
# StrataBox Dedicated Kubernetes Edge Worker Node One-Shot Provisioning Script
#
# Prepares a bare-metal Linux (>= 6.12 recommended) K8s worker node to host the
# StrataBox Edge DaemonSet (`stratabox-edge` namespace):
#   1. Validates OS architecture (x86_64), Linux kernel version, and cgroup v2 Unified Hierarchy.
#   2. Persists and loads required kernel modules (erofs, overlay, tun, fuse, loop, nf_tables,
#      nf_conntrack, plus kvm/kvm_{intel,amd}/vhost_vsock for microvm pools, best-effort ublk_drv).
#   3. Installs and applies `/etc/sysctl.d/99-stratabox-edge.conf` + conntrack/loop modprobe tuning.
#   4. Configures `zswap` and audits active Swap for container `pause`/`resume` reclamation.
#   5. Pre-loads AppArmor profile `/etc/apparmor.d/stratabox-sandbox` (auto-matching host ABI).
#   6. Creates & validates 3-volume NVMe layout (`/var/lib/stratabox/{store,runtime}`) including
#      XFS `ftype=1` + `pquota` and Firecracker Jailer `SUN_LEN < 108 B` same-filesystem check.
#   7. Installs and loads independent split nftables tables:
#      `table inet stratabox_host_guard` (-30) and `table inet stratabox_mgmt_guard` (0).
#   8. Installs `stratabox-edge-preflight.sh` & `stratabox-orphan-gc.sh` on the host.
#   9. Prints exact `kubelet-swap-cgroup.yaml` & `kubectl label/taint` onboarding commands.
#
# Usage:
#   sudo ./deploy/k8s/node-prep/prep-edge-node.sh --pool microvm --node-name edge-bm-01
#   sudo ./deploy/k8s/node-prep/prep-edge-node.sh --pool container --node-name edge-ctr-01

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

POOL_TYPE="${STRATABOX_POOL_TYPE:-container}"
NODE_NAME="$(hostname -s 2>/dev/null || hostname)"
STORE_DIR="${STRATABOX_STORE_DIR:-/var/lib/stratabox/store}"
RUNTIME_DIR="${STRATABOX_WORK_DIR:-/var/lib/stratabox/runtime}"
JAILER_BASE="${STRATABOX_FIRECRACKER_CHROOT_BASE:-/var/lib/stratabox/store/jl}"
SKIP_PACKAGES=0
DRY_RUN=0

usage() {
  cat <<EOF
Usage: sudo $0 [OPTIONS]

Options:
  --pool <container|microvm>   Edge pool type (default: container)
  --node-name <name>           Kubernetes Node name for label/taint instructions (default: ${NODE_NAME})
  --store-dir <dir>            Immutable EROFS/L2/Firecracker store path (default: ${STORE_DIR})
  --runtime-dir <dir>          Writable sandbox upperdir/snapshot path (default: ${RUNTIME_DIR})
  --jailer-base <dir>          Firecracker jailer chroot base (<39 B for SUN_LEN<108 B, default: ${JAILER_BASE})
  --skip-packages              Skip apt-get host utility package installation
  --dry-run                    Print actions without mutating system configuration
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pool) POOL_TYPE="$2"; shift 2 ;;
    --node-name) NODE_NAME="$2"; shift 2 ;;
    --store-dir) STORE_DIR="$2"; shift 2 ;;
    --runtime-dir) RUNTIME_DIR="$2"; shift 2 ;;
    --jailer-base) JAILER_BASE="$2"; shift 2 ;;
    --skip-packages) SKIP_PACKAGES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument '$1'" >&2; usage >&2; exit 2 ;;
  esac
done

case "${POOL_TYPE}" in
  container|microvm) ;;
  *)
    echo "ERROR: --pool must be 'container' or 'microvm' (got '${POOL_TYPE}')." >&2
    exit 2
    ;;
esac

log()  { printf '[prep-edge-node] %s\n' "$*"; }
warn() { printf '[prep-edge-node] WARN: %s\n' "$*" >&2; }
die()  { printf '[prep-edge-node] FATAL: %s\n' "$*" >&2; exit 1; }

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
  die "this script must be run as root (or pass --dry-run to preview)."
fi

# ------------------------------------------------------------------------------
# 1. Host Architecture, Kernel Version & cgroup v2 Unified Hierarchy Checks
# ------------------------------------------------------------------------------
ARCH="$(uname -m)"
[[ "${ARCH}" == "x86_64" ]] || die "unsupported architecture '${ARCH}'; StrataBox requires x86_64."

KREL="$(uname -r)"
KMAJ="${KREL%%.*}"
KREST="${KREL#*.}"
KMIN="${KREST%%[^0-9]*}"
log "Detected host: arch=${ARCH}, kernel=${KREL}, pool=${POOL_TYPE}"

if [[ "${KMAJ}" -lt 5 || ( "${KMAJ}" -eq 5 && "${KMIN}" -lt 19 ) ]]; then
  die "Linux kernel ${KREL} is below hard minimum 5.19 (need cgroup v2 memory.reclaim / cgroup.kill)."
elif [[ "${KMAJ}" -lt 6 || ( "${KMAJ}" -eq 6 && "${KMIN}" -lt 12 ) ]]; then
  warn "Linux kernel ${KREL} < 6.12 (recommended for loop-free EROFS and Landlock ABI v6+)."
fi

if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
  die "cgroup v2 Unified Hierarchy is not mounted at /sys/fs/cgroup (boot with systemd.unified_cgroup_hierarchy=1)."
fi
CONTROLLERS="$(cat /sys/fs/cgroup/cgroup.controllers)"
for req_ctrl in cpu memory pids; do
  if ! grep -qw "${req_ctrl}" <<< "${CONTROLLERS}"; then
    die "cgroup v2 missing required controller '${req_ctrl}' (found: ${CONTROLLERS})."
  fi
done
log "cgroup v2 controllers verified: ${CONTROLLERS}"

# ------------------------------------------------------------------------------
# 2. Optional Host Utility Packages (Debian/Ubuntu)
# ------------------------------------------------------------------------------
if [[ "${SKIP_PACKAGES}" -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
  log "Ensuring host baseline packages are installed..."
  run_cmd apt-get update
  run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    apparmor apparmor-utils erofs-utils e2fsprogs xfsprogs nftables iproute2 util-linux jq curl
fi

# ------------------------------------------------------------------------------
# 3. Persistent Kernel Modules & Modprobe Tuning
# ------------------------------------------------------------------------------
log "Configuring persistent kernel modules (/etc/modules-load.d/stratabox.conf)..."
MODULES=(erofs overlay tun fuse loop nf_tables nf_conntrack)
if [[ "${POOL_TYPE}" == "microvm" ]]; then
  MODULES+=(kvm vhost_vsock)
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  printf '[dry-run] write /etc/modules-load.d/stratabox.conf (%s + ublk_drv)\n' "${MODULES[*]}"
  printf '[dry-run] write /etc/modprobe.d/stratabox-conntrack.conf & stratabox-loop.conf\n'
else
  mkdir -p /etc/modules-load.d /etc/modprobe.d
  {
    echo "# Managed by StrataBox prep-edge-node.sh (pool=${POOL_TYPE})"
    for m in "${MODULES[@]}"; do
      echo "${m}"
    done
    echo "ublk_drv"
  } > /etc/modules-load.d/stratabox.conf
  echo "options nf_conntrack hashsize=262144" > /etc/modprobe.d/stratabox-conntrack.conf
  echo "options loop max_loop=1024" > /etc/modprobe.d/stratabox-loop.conf
fi

for m in "${MODULES[@]}"; do
  run_cmd modprobe "${m}" || warn "modprobe ${m} returned non-zero (may be built-in)"
done
if [[ "${POOL_TYPE}" == "microvm" ]]; then
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null || warn "neither kvm_intel nor kvm_amd loaded"
    [[ -c /dev/kvm ]] || die "microvm pool requires /dev/kvm (enable Intel VT-x / AMD-V in BIOS)."
  else
    echo "[dry-run] modprobe kvm_intel || modprobe kvm_amd"
  fi
fi
if [[ "${DRY_RUN}" -eq 0 ]]; then
  modprobe ublk_drv 2>/dev/null || true
fi

# ------------------------------------------------------------------------------
# 4. Production Sysctl Baseline (`/etc/sysctl.d/99-stratabox-edge.conf`)
# ------------------------------------------------------------------------------
SYSCTL_SRC="${SCRIPT_DIR}/99-stratabox-edge.conf"
[[ -f "${SYSCTL_SRC}" ]] || die "missing ${SYSCTL_SRC}"
log "Installing ${SYSCTL_SRC} -> /etc/sysctl.d/99-stratabox-edge.conf..."
run_cmd install -m 0644 "${SYSCTL_SRC}" /etc/sysctl.d/99-stratabox-edge.conf
run_cmd sysctl --system >/dev/null

# ------------------------------------------------------------------------------
# 5. zswap & Host Swap Audit (Required for Container pause/resume Reclamation)
# ------------------------------------------------------------------------------
log "Enabling zswap (zstd + zsmalloc, max_pool_percent=25)..."
if [[ "${DRY_RUN}" -eq 0 && -d /sys/module/zswap/parameters ]]; then
  echo 1         > /sys/module/zswap/parameters/enabled          2>/dev/null || true
  echo zstd      > /sys/module/zswap/parameters/compressor       2>/dev/null || true
  echo zsmalloc  > /sys/module/zswap/parameters/zpool            2>/dev/null || true
  echo 25        > /sys/module/zswap/parameters/max_pool_percent 2>/dev/null || true
  echo 1         > /sys/module/zswap/parameters/shrinker_enabled 2>/dev/null || true
fi

if command -v swapon >/dev/null 2>&1; then
  ACTIVE_SWAP="$(swapon --show=NAME,SIZE,PRIO --noheadings 2>/dev/null || true)"
  if [[ -z "${ACTIVE_SWAP}" ]]; then
    warn "No active host swap partition/file detected!"
    warn "Container pause() relies on swap + kubelet NodeSwap (kubelet-swap-cgroup.yaml) for anonymous page reclaim."
    warn "Provision a dedicated NVMe swap partition (e.g. mkswap /dev/nvme2n1 && swapon -p 100 /dev/nvme2n1)."
  else
    log "Active swap verified: $(echo "${ACTIVE_SWAP}" | tr '\n' '; ')"
  fi
fi

# ------------------------------------------------------------------------------
# 6. Pre-Load AppArmor Profile (`/etc/apparmor.d/stratabox-sandbox`)
# ------------------------------------------------------------------------------
AA_SRC="${SCRIPT_DIR}/stratabox-sandbox.apparmor"
[[ -f "${AA_SRC}" ]] || die "missing ${AA_SRC}"
if [[ -r /sys/kernel/security/apparmor/profiles ]]; then
  AA_ABI="abi <abi/3.0>,"
  if [[ -e /etc/apparmor.d/abi/5.0 ]]; then
    AA_ABI="abi <abi/5.0>,"
  elif [[ -e /etc/apparmor.d/abi/4.0 ]]; then
    AA_ABI="abi <abi/4.0>,"
  fi
  log "Installing AppArmor profile stratabox-sandbox (${AA_ABI})..."
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] render ${AA_SRC} with '${AA_ABI}' -> /etc/apparmor.d/stratabox-sandbox && apparmor_parser -r"
  else
    mkdir -p /etc/apparmor.d
    sed "s|^abi <abi/[0-9.]*>,|${AA_ABI}|" "${AA_SRC}" > /etc/apparmor.d/stratabox-sandbox
    chmod 0644 /etc/apparmor.d/stratabox-sandbox
    apparmor_parser -r /etc/apparmor.d/stratabox-sandbox
    grep -Eq '^stratabox-sandbox ' /sys/kernel/security/apparmor/profiles || \
      die "AppArmor profile 'stratabox-sandbox' failed to appear in /sys/kernel/security/apparmor/profiles."
    log "AppArmor profile loaded: $(grep -E '^stratabox-sandbox ' /sys/kernel/security/apparmor/profiles)"
  fi
else
  warn "AppArmor securityfs not active on this host; skipping AppArmor profile pre-load."
fi

# ------------------------------------------------------------------------------
# 7. Create & Validate NVMe Storage Directories + XFS pquota / ftype=1
# ------------------------------------------------------------------------------
log "Creating and validating StrataBox storage directories..."
run_cmd mkdir -p \
  "${STORE_DIR}" \
  "${STORE_DIR}/firecracker" \
  "${JAILER_BASE}" \
  "${RUNTIME_DIR}" \
  /var/run/stratabox-drain

if [[ "${#JAILER_BASE}" -gt 38 ]]; then
  die "--jailer-base '${JAILER_BASE}' (${#JAILER_BASE} B) exceeds 38 B safe budget for 108 B SUN_LEN; use e.g. /var/lib/stratabox/store/jl."
fi

if [[ "${DRY_RUN}" -eq 0 ]]; then
  for d in "${STORE_DIR}" "${RUNTIME_DIR}" "${JAILER_BASE}"; do
    fstype="$(findmnt -no FSTYPE -T "${d}")"
    if [[ "${fstype}" != "xfs" && "${fstype}" != "ext4" ]]; then
      die "${d} is mounted on unsupported filesystem '${fstype}' (require ext4 or xfs, never tmpfs/nfs)."
    fi
    log "Filesystem verified: ${d} -> ${fstype}"
  done

  # Validate XFS ftype=1 and pquota on writable runtime volume
  RT_FS="$(findmnt -no FSTYPE -T "${RUNTIME_DIR}")"
  RT_OPTS="$(findmnt -no OPTIONS -T "${RUNTIME_DIR}")"
  if [[ "${RT_FS}" == "xfs" ]]; then
    if command -v xfs_info >/dev/null 2>&1; then
      xfs_info "${RUNTIME_DIR}" | grep -q 'ftype=1' || \
        die "XFS at ${RUNTIME_DIR} lacks ftype=1 (required by OverlayFS)."
      log "XFS ftype=1 verified on ${RUNTIME_DIR}"
    fi
    if [[ ",${RT_OPTS}," == *",pquota,"* || ",${RT_OPTS}," == *",prjquota,"* ]]; then
      log "XFS pquota mount option verified on ${RUNTIME_DIR}"
      if command -v xfs_quota >/dev/null 2>&1; then
        xfs_quota -x -c 'state' "${RUNTIME_DIR}" | grep -i -E 'Project|Accounting|Enforcement' || true
      fi
    else
      warn "XFS ${RUNTIME_DIR} is mounted WITHOUT 'pquota' (options=${RT_OPTS})."
      warn "Remount with '-o pquota' and persist in /etc/fstab for per-sandbox disk/inode hard quotas."
    fi
  elif [[ "${RT_FS}" == "ext4" ]]; then
    if [[ ",${RT_OPTS}," != *",prjquota,"* ]]; then
      warn "ext4 ${RUNTIME_DIR} is mounted WITHOUT 'prjquota' (options=${RT_OPTS})."
    else
      log "ext4 prjquota mount option verified on ${RUNTIME_DIR}"
    fi
  fi

  # Verify jailer chroot base shares filesystem with store and lacks nodev/noexec
  JB_OPTS="$(findmnt -no OPTIONS -T "${JAILER_BASE}")"
  if [[ ",${JB_OPTS}," == *",nodev,"* || ",${JB_OPTS}," == *",noexec,"* ]]; then
    die "${JAILER_BASE} is mounted with nodev or noexec (${JB_OPTS}); Firecracker jailer requires device mknod and exec."
  fi
  if [[ "$(stat -c %d "${STORE_DIR}")" != "$(stat -c %d "${JAILER_BASE}")" ]]; then
    warn "${STORE_DIR} and ${JAILER_BASE} are on different filesystems; jailer zero-copy hardlinks will fall back to bind-mounts."
  else
    log "Same-filesystem hardlink alignment verified: ${STORE_DIR} == ${JAILER_BASE} (SUN_LEN safe: ${#JAILER_BASE} B)"
  fi
fi

# ------------------------------------------------------------------------------
# 8. Install & Load Split nftables Guard Tables (Independent Names, No Conflict)
# ------------------------------------------------------------------------------
HOST_NFT_SRC="${SCRIPT_DIR}/stratabox-host-guard.nft"
MGMT_NFT_SRC="${SCRIPT_DIR}/stratabox-mgmt-guard.nft"
[[ -f "${HOST_NFT_SRC}" ]] || die "missing ${HOST_NFT_SRC}"
[[ -f "${MGMT_NFT_SRC}" ]] || die "missing ${MGMT_NFT_SRC}"

log "Installing and loading split nftables guard tables..."
run_cmd mkdir -p /etc/nftables.d
run_cmd install -m 0640 "${HOST_NFT_SRC}" /etc/nftables.d/stratabox-host-guard.nft
run_cmd install -m 0640 "${MGMT_NFT_SRC}" /etc/nftables.d/stratabox-mgmt-guard.nft

if command -v nft >/dev/null 2>&1; then
  run_cmd nft -f /etc/nftables.d/stratabox-host-guard.nft
  run_cmd nft -f /etc/nftables.d/stratabox-mgmt-guard.nft
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    nft list table inet stratabox_host_guard >/dev/null
    nft list table inet stratabox_mgmt_guard >/dev/null
    log "Verified independent nftables tables: inet stratabox_host_guard (-30) & inet stratabox_mgmt_guard (0)"
  fi
  if [[ "${DRY_RUN}" -eq 0 && -f /etc/nftables.conf ]]; then
    if ! grep -Fq 'include "/etc/nftables.d/stratabox-*.nft"' /etc/nftables.conf; then
      echo 'include "/etc/nftables.d/stratabox-*.nft"' >> /etc/nftables.conf
      log "Persisted include rule in /etc/nftables.conf"
    fi
  fi
else
  die "nft (nftables) binary not found; install nftables before deploying StrataBox Edge."
fi

# ------------------------------------------------------------------------------
# 9. Install Host Helper Scripts (Preflight & Orphan GC)
# ------------------------------------------------------------------------------
log "Installing preflight and orphan GC scripts..."
run_cmd mkdir -p /usr/local/libexec /usr/local/sbin
run_cmd install -m 0755 "${SCRIPT_DIR}/stratabox-edge-preflight.sh" /usr/local/libexec/stratabox-edge-preflight.sh
run_cmd install -m 0750 "${SCRIPT_DIR}/stratabox-orphan-gc.sh" /usr/local/sbin/stratabox-orphan-gc.sh

# ------------------------------------------------------------------------------
# 10. Print Kubernetes Onboarding Next Steps (Kubelet Swap Patch + Labels + Taint)
# ------------------------------------------------------------------------------
cat <<EOF

================================================================================
StrataBox K8s Edge Node Baseline Complete (pool=${POOL_TYPE}, node=${NODE_NAME})
================================================================================

Next Steps to Onboard This Node into Kubernetes:

1. Apply Kubelet Swap & systemd cgroup v2 patch (required for container pause/resume):
   Review and merge: ${SCRIPT_DIR}/kubelet-swap-cgroup.yaml
   into /var/lib/kubelet/config.yaml (or /etc/kubernetes/kubelet.conf.d/20-stratabox.conf), then:
     sudo systemctl daemon-reload && sudo systemctl restart kubelet

2. Review cluster-specific CIDRs in nftables guards:
   - /etc/nftables.d/stratabox-host-guard.nft  (set allowed_internal_dns_v4)
   - /etc/nftables.d/stratabox-mgmt-guard.nft  (set allowed_control_cidrs_v4)

3. Apply Kubernetes Node labels and taint (from your control machine):
     kubectl label node ${NODE_NAME} \\
       stratabox.io/role=edge \\
       stratabox.io/pool=${POOL_TYPE} \\
       --overwrite

     kubectl taint node ${NODE_NAME} \\
       stratabox.io/edge=true:NoSchedule \\
       --overwrite
EOF

if [[ "${POOL_TYPE}" == "microvm" ]]; then
  cat <<EOF

4. [MicroVM Pool Required] Stage matching Firecracker artifacts on host:
   Place matching Firecracker & jailer binaries (e.g. v1.18.0), uncompressed vmlinux,
   modules.txt, and matching vermagic modules/*.ko in:
     ${STORE_DIR}/firecracker/
EOF
fi

cat <<EOF

5. Verify node readiness (once stratabox CLI is available or via DaemonSet preflight initContainer):
     sudo STRATABOX_POOL_TYPE=${POOL_TYPE} /usr/local/libexec/stratabox-edge-preflight.sh
================================================================================
EOF
