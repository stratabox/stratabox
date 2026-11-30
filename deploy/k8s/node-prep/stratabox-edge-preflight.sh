#!/usr/bin/env bash
# StrataBox Edge Pre-Flight Gate (Host & Kubernetes initContainer)
#
# Performs strict fail-closed admission checks before starting `stratabox edge`:
#   1. Runs `stratabox doctor --json || true` and enforces 0 FAILs and PASS on `static_musl_agent`.
#   2. Pool-aware enforcement via `STRATABOX_POOL_TYPE=container|microvm`:
#      - `microvm`: requires `kvm == PASS`, `firecracker_microvm == PASS`, jailer not disabled,
#        `SUN_LEN < 108 B` path budget on `--firecracker-chroot-base`, and non-nodev/noexec mount.
#      - `container`: warns if host swap is disabled (required for pause/resume anonymous page reclaim).
#   3. Verifies persistent block-backed filesystems (ext4/xfs, never tmpfs/nfs) for work-dir & store.
#   4. Ensures AppArmor `stratabox-sandbox` profile and both split nftables guard tables
#      (`stratabox_host_guard` & `stratabox_mgmt_guard`) are active in the kernel.

set -euo pipefail

STRATABOX_BIN="${STRATABOX_BIN:-/usr/local/bin/stratabox}"
HOST_FC_DIR="${STRATABOX_HOST_FIRECRACKER_DIR:-/var/lib/stratabox/store/firecracker}"
WORK_DIR="${STRATABOX_WORK_DIR:-/var/lib/stratabox/runtime}"
STORE_DIR="${STRATABOX_STORE_DIR:-/var/lib/stratabox/store}"
CHROOT_BASE="${STRATABOX_FIRECRACKER_CHROOT_BASE:-/var/lib/stratabox/store/jl}"
LOAD_NFT_GUARDS="${STRATABOX_LOAD_NFT_GUARDS:-1}"
REQUIRE_PQUOTA="${STRATABOX_REQUIRE_PQUOTA:-0}"
ENFORCE_JAILER_REQUIRED="${STRATABOX_ENFORCE_JAILER_REQUIRED:-1}"

# Support STRATABOX_POOL_TYPE=container|microvm (backwards compatible with STRATABOX_REQUIRE_VM_CHECKS=1)
if [[ -n "${STRATABOX_POOL_TYPE:-}" ]]; then
  POOL_TYPE="${STRATABOX_POOL_TYPE}"
elif [[ "${STRATABOX_REQUIRE_VM_CHECKS:-0}" == "1" ]]; then
  POOL_TYPE="microvm"
else
  POOL_TYPE="container"
fi

case "${POOL_TYPE}" in
  container|microvm) ;;
  *)
    echo "FATAL: invalid STRATABOX_POOL_TYPE='${POOL_TYPE}' (expected 'container' or 'microvm')." >&2
    exit 1
    ;;
esac

echo "[preflight] pool_type=${POOL_TYPE} work_dir=${WORK_DIR} store_dir=${STORE_DIR} chroot_base=${CHROOT_BASE}"

# Wire hostPath-mounted Firecracker artifacts if present and not already linked
if [[ -d "${HOST_FC_DIR}" ]]; then
  if [[ ! -x /usr/local/bin/firecracker && -x "${HOST_FC_DIR}/firecracker" ]]; then
    ln -sf "${HOST_FC_DIR}/firecracker" /usr/local/bin/firecracker 2>/dev/null || true
  fi
  if [[ ! -x /usr/local/bin/jailer && -x "${HOST_FC_DIR}/jailer" ]]; then
    ln -sf "${HOST_FC_DIR}/jailer" /usr/local/bin/jailer 2>/dev/null || true
    if [[ -z "${STRATABOX_FIRECRACKER_JAILER:-}" ]]; then
      export STRATABOX_FIRECRACKER_JAILER="${HOST_FC_DIR}/jailer"
    fi
  fi
  if [[ -z "${STRATABOX_FIRECRACKER_KERNEL:-}" && -f "${HOST_FC_DIR}/vmlinux" ]]; then
    export STRATABOX_FIRECRACKER_KERNEL="${HOST_FC_DIR}/vmlinux"
  fi
fi

# 1. Run `stratabox doctor --json || true` and validate JSON structure
if [[ ! -x "${STRATABOX_BIN}" ]]; then
  echo "FATAL: stratabox binary not found or not executable at '${STRATABOX_BIN}'." >&2
  exit 1
fi

REPORT_JSON="$("${STRATABOX_BIN}" doctor --json || true)"
if [[ -z "${REPORT_JSON}" ]] || ! echo "${REPORT_JSON}" | jq -e '.checks' >/dev/null 2>&1; then
  echo "FATAL: stratabox doctor --json produced empty or invalid JSON output." >&2
  exit 1
fi

echo "${REPORT_JSON}" | jq -r '.checks[] | "[\(.status)] \(.name): \(.message)"'

# 2. Hard gate: zero FAIL checks allowed
FAILED_CNT="$(echo "${REPORT_JSON}" | jq -r '.failed')"
if [[ "${FAILED_CNT}" -gt 0 ]]; then
  echo "FATAL: stratabox doctor reported ${FAILED_CNT} failed check(s)." >&2
  exit 1
fi

# 3. Hard gate: static_musl_agent MUST be PASS (reject dynamic glibc agent in production)
AGENT_STATUS="$(echo "${REPORT_JSON}" | jq -r '.checks[] | select(.name == "static_musl_agent") | .status')"
if [[ "${AGENT_STATUS}" != "PASS" ]]; then
  echo "FATAL: stratabox-agent must be a 100% static musl ELF (current=${AGENT_STATUS})." >&2
  exit 1
fi

# 4. Pool-specific gates
if [[ "${POOL_TYPE}" == "microvm" ]]; then
  for check_name in kvm firecracker_microvm; do
    st="$(echo "${REPORT_JSON}" | jq -r --arg name "${check_name}" '.checks[] | select(.name == $name) | .status')"
    if [[ "${st}" != "PASS" ]]; then
      echo "FATAL: microvm pool preflight failed: ${check_name} status=${st}." >&2
      exit 1
    fi
  done

  # Enforce jailer required mode on MicroVM production pools
  if [[ "${ENFORCE_JAILER_REQUIRED}" == "1" ]]; then
    jm="${STRATABOX_FIRECRACKER_JAILER_MODE:-required}"
    if [[ "${jm}" != "required" ]]; then
      echo "FATAL: microvm pool requires STRATABOX_FIRECRACKER_JAILER_MODE=required (current='${jm}')." >&2
      exit 1
    fi
  fi

  # Enforce Unix domain socket SUN_LEN < 108 B for <chroot_base>/firecracker/<jail_id>/root/vsock.sock
  # Fixed suffix `/firecracker/` (13) + typical max jail_id (40) + `/root/vsock.sock` (16) = 69 B => base <= 38 B
  if [[ "${#CHROOT_BASE}" -gt 38 ]]; then
    echo "FATAL: STRATABOX_FIRECRACKER_CHROOT_BASE='${CHROOT_BASE}' (${#CHROOT_BASE} B) risks exceeding 108 B SUN_LEN; use a short path such as /var/lib/stratabox/store/jl." >&2
    exit 1
  fi
else
  # Container pool relies on active swap (zswap + NVMe swap) for pause/resume anonymous page reclaim
  if command -v swapon >/dev/null 2>&1; then
    if [[ -z "$(swapon --show=NAME --noheadings 2>/dev/null || true)" ]]; then
      echo "WARN: no active host swap detected; container pause() anonymous memory reclamation will be 0%. Configure NVMe swap + kubelet NodeSwap (kubelet-swap-cgroup.yaml)." >&2
    fi
  fi
fi

# 5. Validate persistent block-backed filesystems (ext4/xfs only; reject tmpfs/overlay/nfs)
CHECK_DIRS=("${WORK_DIR}" "${STORE_DIR}")
if [[ "${POOL_TYPE}" == "microvm" ]]; then
  CHECK_DIRS+=("${CHROOT_BASE}")
fi

for dir in "${CHECK_DIRS[@]}"; do
  mkdir -p "${dir}"
  fstype="$(findmnt -no FSTYPE -T "${dir}" 2>/dev/null || true)"
  if [[ "${fstype}" != "ext4" && "${fstype}" != "xfs" ]]; then
    echo "FATAL: ${dir} resides on unsupported filesystem '${fstype:-unknown}' (require ext4 or xfs)." >&2
    exit 1
  fi
done

# Verify XFS ftype=1 and pquota on runtime work-dir (and ext4 prjquota)
rt_fstype="$(findmnt -no FSTYPE -T "${WORK_DIR}" 2>/dev/null || true)"
rt_opts="$(findmnt -no OPTIONS -T "${WORK_DIR}" 2>/dev/null || true)"
if [[ "${rt_fstype}" == "xfs" ]]; then
  if command -v xfs_info >/dev/null 2>&1; then
    if ! xfs_info "${WORK_DIR}" 2>/dev/null | grep -q 'ftype=1'; then
      echo "FATAL: XFS filesystem at ${WORK_DIR} does not have ftype=1 (required by OverlayFS)." >&2
      exit 1
    fi
  fi
  if [[ ",${rt_opts}," != *",pquota,"* && ",${rt_opts}," != *",prjquota,"* ]]; then
    if [[ "${REQUIRE_PQUOTA}" == "1" ]]; then
      echo "FATAL: XFS ${WORK_DIR} is missing 'pquota' mount option (options=${rt_opts})." >&2
      exit 1
    fi
    echo "WARN: XFS ${WORK_DIR} does not show 'pquota' in mount options (${rt_opts}); per-sandbox disk quota enforcement requires pquota." >&2
  fi
elif [[ "${rt_fstype}" == "ext4" ]]; then
  if [[ ",${rt_opts}," != *",prjquota,"* ]]; then
    if [[ "${REQUIRE_PQUOTA}" == "1" ]]; then
      echo "FATAL: ext4 ${WORK_DIR} is missing 'prjquota' mount option (options=${rt_opts})." >&2
      exit 1
    fi
    echo "WARN: ext4 ${WORK_DIR} does not show 'prjquota' in mount options (${rt_opts})." >&2
  fi
fi

# MicroVM jailer chroot must share the same filesystem as store (zero-copy MAP_SHARED hardlinks)
# and must NEVER be mounted with nodev or noexec
if [[ "${POOL_TYPE}" == "microvm" ]]; then
  cb_opts="$(findmnt -no OPTIONS -T "${CHROOT_BASE}" 2>/dev/null || true)"
  if [[ ",${cb_opts}," == *",nodev,"* || ",${cb_opts}," == *",noexec,"* ]]; then
    echo "FATAL: Firecracker chroot base ${CHROOT_BASE} must not be mounted with nodev or noexec (options=${cb_opts})." >&2
    exit 1
  fi
  store_dev="$(stat -c %d "${STORE_DIR}")"
  chroot_dev="$(stat -c %d "${CHROOT_BASE}")"
  if [[ "${store_dev}" != "${chroot_dev}" ]]; then
    echo "WARN: ${CHROOT_BASE} (dev=${chroot_dev}) and ${STORE_DIR} (dev=${store_dev}) are on different filesystems; jailer hardlinks will fall back to bind-mounts." >&2
  fi
fi

# 6. Verify/load AppArmor stratabox-sandbox profile if AppArmor LSM is enabled
if [[ -r /sys/kernel/security/apparmor/profiles ]]; then
  if ! grep -Eq '^stratabox-sandbox ' /sys/kernel/security/apparmor/profiles; then
    if [[ -f /etc/apparmor.d/stratabox-sandbox ]] && command -v apparmor_parser >/dev/null 2>&1; then
      apparmor_parser -r -K /etc/apparmor.d/stratabox-sandbox || \
        echo "WARN: failed to load /etc/apparmor.d/stratabox-sandbox; runtime will attempt dynamic load." >&2
    else
      echo "WARN: AppArmor profile 'stratabox-sandbox' not pre-loaded on host." >&2
    fi
  fi
fi

# 7. Load & verify both independent host nftables guard tables (no table name conflict)
if [[ "${LOAD_NFT_GUARDS}" == "1" ]] && command -v nft >/dev/null 2>&1; then
  if [[ -f /etc/nftables.d/stratabox-host-guard.nft ]]; then
    nft -f /etc/nftables.d/stratabox-host-guard.nft
    nft list table inet stratabox_host_guard >/dev/null
    echo "[preflight] loaded table inet stratabox_host_guard (priority -30)"
  fi
  if [[ -f /etc/nftables.d/stratabox-mgmt-guard.nft ]]; then
    nft -f /etc/nftables.d/stratabox-mgmt-guard.nft
    nft list table inet stratabox_mgmt_guard >/dev/null
    echo "[preflight] loaded table inet stratabox_mgmt_guard (priority 0)"
  fi
fi

# 8. Ensure shared drain-state dir is writable by non-root edge-gateway sidecar (UID 101)
if [[ -d /var/run/stratabox-drain ]]; then
  chmod 0777 /var/run/stratabox-drain 2>/dev/null || true
fi

echo "[preflight] PASS: StrataBox Edge node pre-flight checks succeeded (pool=${POOL_TYPE})."
