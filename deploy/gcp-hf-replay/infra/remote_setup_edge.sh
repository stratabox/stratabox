#!/usr/bin/env bash
# ==============================================================================
# remote_setup_edge.sh
# Configures each 32-vCPU / 128 GiB RAM / 4x375 GiB NVMe Edge node:
#   - Mode `--kernel-only`: upgrades Ubuntu 24.04 kernel (< 6.12) to HWE 6.14+/7.0
#   - Full mode:
#     * Vol-A (/var/lib/stratabox/store): RAID-0 XFS over NVMe SSD 0+1 (750 GiB)
#       holding immutable EROFS images, L2 cache, Firecracker vmlinux/jailer, AND
#       Jailer chroot `/var/lib/stratabox/store/jl` on the SAME filesystem (zero-copy hardlink DAX)
#     * Vol-B (/var/lib/stratabox/runtime): NVMe SSD 2 (375 GiB) formatted XFS
#       `-m crc=1,finobt=1,reflink=1 -n ftype=1 -i size=512` mounted `noatime,nodiratime,pquota`
#     * Vol-C (Swap): Dedicated NVMe swap on SSD 3 (64+ GiB) + zswap (zstd/zsmalloc/25%)
#     * Shared NFSv4 mount at /mnt/shared-3fs (`--shared-3fs-dir /mnt/shared-3fs/layers`)
#     * Host packages for all 4 backends: Firecracker + Jailer, QEMU + /dev/vhost-vsock,
#       gcc/g++/make, Python sympy/numpy/scipy/pandas/mpmath/pytest (for FnCall warm workers),
#       and fuse3/libfuse3 (for 256 KiB chunked EROFS+FUSE sparse-read measurement)
#     * Verifies `stratabox doctor --json` reports 0 FAILs
# ==============================================================================
set -euo pipefail

DEPLOY_DIR="/opt/stratabox-deploy"
EDGE_ID="${EDGE_ID:-edge-01}"
EDGE_INTERNAL_IP="${EDGE_INTERNAL_IP:-127.0.0.1}"
LOADGEN_INTERNAL_IP="${LOADGEN_INTERNAL_IP:-}"
EDGE_PORT="${EDGE_PORT:-19001}"
EDGE_MAX_SANDBOXES="${EDGE_MAX_SANDBOXES:-1024}"
EDGE_MEMORY_MB="${EDGE_MEMORY_MB:-1048576}"
EDGE_CPU_CORES="${EDGE_CPU_CORES:-32}"
EDGE_PIDS_MAX="${EDGE_PIDS_MAX:-512}"
EDGE_SWAP_GB="${EDGE_SWAP_GB:-64}"
EDGE_FIRECRACKER_JAILER_MODE="${EDGE_FIRECRACKER_JAILER_MODE:-auto}"

log()  { printf '[setup-edge:%s] %s\n' "${EDGE_ID}" "$*"; }
warn() { printf '[setup-edge:%s] WARN: %s\n' "${EDGE_ID}" "$*" >&2; }
die()  { printf '[setup-edge:%s] FATAL: %s\n' "${EDGE_ID}" "$*" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive

kernel_ge_612() {
  local kv major minor
  kv="$(uname -r | cut -d- -f1)"
  major="$(echo "${kv}" | cut -d. -f1)"
  minor="$(echo "${kv}" | cut -d. -f2)"
  if [[ "${major}" -gt 6 ]] || { [[ "${major}" -eq 6 ]] && [[ "${minor}" -ge 12 ]]; }; then
    return 0
  fi
  return 1
}

# ------------------------------------------------------------------------------
# Mode 1: --kernel-only (install Ubuntu 24.04 HWE kernel >= 6.14 if < 6.12)
# ------------------------------------------------------------------------------
if [[ "${1:-}" == "--kernel-only" ]]; then
  if kernel_ge_612; then
    log "Running kernel $(uname -r) is already >= 6.12; no reboot needed."
    rm -f /run/stratabox-needs-reboot
    exit 0
  fi
  log "Running kernel $(uname -r) < 6.12; installing linux-generic-hwe-24.04..."
  apt-get update -qq
  apt-get install -y -qq linux-generic-hwe-24.04
  touch /run/stratabox-needs-reboot
  log "HWE kernel installed; flagged /run/stratabox-needs-reboot."
  exit 0
fi

# ------------------------------------------------------------------------------
# Mode 2: Full Edge Node Provisioning
# ------------------------------------------------------------------------------
log "Installing runtime packages (QEMU, EROFS, XFS, FUSE3, NFS, GCC/G++, SymPy/NumPy/SciPy/Pandas)..."
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  apparmor apparmor-utils \
  erofs-utils e2fsprogs xfsprogs mdadm nfs-common \
  nftables iproute2 jq curl ca-certificates zstd procps fdisk \
  fuse3 libfuse3-3 \
  qemu-system-x86 qemu-utils \
  build-essential git \
  python3 python3-venv python3-pip \
  python3-sympy python3-numpy python3-scipy python3-pandas python3-mpmath python3-pytest

# ------------------------------------------------------------------------------
# 1. Configure 4x375 GiB Local NVMe SSDs: Vol-A (store+jl), Vol-B (runtime XFS pquota), Vol-C (swap)
# ------------------------------------------------------------------------------
mkdir -p /var/lib/stratabox/store /var/lib/stratabox/runtime

SSD0="/dev/disk/by-id/google-local-nvme-ssd-0"
SSD1="/dev/disk/by-id/google-local-nvme-ssd-1"
SSD2="/dev/disk/by-id/google-local-nvme-ssd-2"
SSD3="/dev/disk/by-id/google-local-nvme-ssd-3"
[[ -b "${SSD0}" ]] || SSD0="/dev/disk/by-id/google-vola"
[[ -b "${SSD2}" ]] || SSD2="/dev/disk/by-id/google-volb"
[[ -b "${SSD3}" ]] || SSD3="/dev/disk/by-id/google-volc"

systemctl stop stratabox-edge.service 2>/dev/null || true

# Vol-A: NVMe SSD 0 + 1 -> /var/lib/stratabox/store (750 GiB RAID-0 XFS)
if [[ -b "${SSD0}" ]] && ! mountpoint -q /var/lib/stratabox/store; then
  if [[ -b "${SSD1}" ]]; then
    if [[ ! -b /dev/md0 ]]; then
      mdadm --assemble /dev/md0 "${SSD0}" "${SSD1}" 2>/dev/null || \
        mdadm --create /dev/md0 --level=0 --raid-devices=2 --force --run "${SSD0}" "${SSD1}"
    fi
    VOL_A_DEV="/dev/md0"
  else
    VOL_A_DEV="${SSD0}"
  fi
  if ! blkid "${VOL_A_DEV}" >/dev/null 2>&1; then
    log "Formatting Vol-A (${VOL_A_DEV}) as XFS (reflink=1, ftype=1)..."
    mkfs.xfs -f -m crc=1,finobt=1,reflink=1 -n ftype=1 "${VOL_A_DEV}" >/dev/null
  fi
  mount -o noatime,nodiratime "${VOL_A_DEV}" /var/lib/stratabox/store
  if ! grep -q " /var/lib/stratabox/store " /etc/fstab; then
    echo "${VOL_A_DEV} /var/lib/stratabox/store xfs defaults,noatime,nodiratime,nofail 0 2" >> /etc/fstab
  fi
fi

# Vol-B: NVMe SSD 2 -> /var/lib/stratabox/runtime (375 GiB XFS with pquota,reflink=1,ftype=1)
if [[ -b "${SSD2}" ]] && ! mountpoint -q /var/lib/stratabox/runtime; then
  if ! blkid "${SSD2}" >/dev/null 2>&1; then
    log "Formatting Vol-B (${SSD2}) as XFS (pquota, reflink=1, ftype=1, isize=512)..."
    mkfs.xfs -f -m crc=1,finobt=1,reflink=1 -n ftype=1 -i size=512 "${SSD2}" >/dev/null
  fi
  mount -o noatime,nodiratime,pquota "${SSD2}" /var/lib/stratabox/runtime
  if ! grep -q " /var/lib/stratabox/runtime " /etc/fstab; then
    echo "${SSD2} /var/lib/stratabox/runtime xfs defaults,noatime,nodiratime,pquota,nofail 0 2" >> /etc/fstab
  fi
fi

mkdir -p \
  /var/lib/stratabox/store/images \
  /var/lib/stratabox/store/l2-cache \
  /var/lib/stratabox/store/vm-images \
  /var/lib/stratabox/store/compile-cache \
  /var/lib/stratabox/store/firecracker/modules \
  /var/lib/stratabox/store/jl \
  /var/lib/stratabox/runtime/storage/images \
  /var/lib/stratabox/runtime/runtime \
  /var/lib/stratabox/runtime/snapshots \
  /var/lib/stratabox/runtime/var/firecracker/modules

chmod 0755 /var/lib/stratabox /var/lib/stratabox/store /var/lib/stratabox/store/jl /var/lib/stratabox/runtime

# Bind-mount store/images onto runtime/storage/images so local images and jl share Vol-A st_dev for hardlink DAX.
if ! mountpoint -q /var/lib/stratabox/runtime/storage/images; then
  mount --bind /var/lib/stratabox/store/images /var/lib/stratabox/runtime/storage/images
fi

# Vol-C: Dedicated NVMe Swap on SSD 3 + zswap (zstd / zsmalloc / 25%)
if [[ "${EDGE_SWAP_GB}" -gt 0 ]]; then
  if [[ -b "${SSD3}" ]]; then
    if ! swapon --show | grep -q "$(readlink -f "${SSD3}")"; then
      log "Configuring dedicated NVMe swap on Vol-C (${SSD3})..."
      # Create a ${EDGE_SWAP_GB}GiB partition p1 on SSD3 if not already partitioned
      PART1="${SSD3}-part1"
      if [[ ! -b "${PART1}" ]]; then
        sfdisk --quiet "${SSD3}" <<EOF || true
label: gpt
size=${EDGE_SWAP_GB}GiB, type=swap
EOF
        partprobe "${SSD3}" 2>/dev/null || true
        udevadm settle || sleep 1
      fi
      SWAP_TARGET="${PART1}"
      [[ -b "${SWAP_TARGET}" ]] || SWAP_TARGET="${SSD3}"
      mkswap -f "${SWAP_TARGET}" >/dev/null
      swapon -p 100 "${SWAP_TARGET}" || true
    fi
  elif ! swapon --show | grep -q '/var/lib/stratabox/store/swapfile'; then
    SWAPFILE="/var/lib/stratabox/store/swapfile"
    fallocate -l "${EDGE_SWAP_GB}G" "${SWAPFILE}" || dd if=/dev/zero of="${SWAPFILE}" bs=1M count="$((EDGE_SWAP_GB * 1024))" status=none
    chmod 0600 "${SWAPFILE}"
    mkswap "${SWAPFILE}" >/dev/null
    swapon -p 100 "${SWAPFILE}"
  fi

  modprobe zstd 2>/dev/null || true
  modprobe zsmalloc 2>/dev/null || true
  if [[ -d /sys/module/zswap/parameters ]]; then
    echo zstd     > /sys/module/zswap/parameters/compressor       2>/dev/null || true
    echo zsmalloc > /sys/module/zswap/parameters/zpool            2>/dev/null || true
    echo 25       > /sys/module/zswap/parameters/max_pool_percent 2>/dev/null || true
    echo Y        > /sys/module/zswap/parameters/enabled          2>/dev/null || true
  fi
fi

# ------------------------------------------------------------------------------
# 2. Mount Shared NFSv4 /mnt/shared-3fs from LoadGen
# ------------------------------------------------------------------------------
if [[ -n "${LOADGEN_INTERNAL_IP}" ]]; then
  mkdir -p /mnt/shared-3fs
  if ! mountpoint -q /mnt/shared-3fs; then
    log "Mounting NFSv4 ${LOADGEN_INTERNAL_IP}:/mnt/shared-3fs -> /mnt/shared-3fs..."
    mount -t nfs4 -o rw,noatime,nodiratime,rsize=262144,wsize=262144,hard,timeo=600,retrans=2 \
      "${LOADGEN_INTERNAL_IP}:/mnt/shared-3fs" /mnt/shared-3fs
  fi
fi

# ------------------------------------------------------------------------------
# 3. Load Kernel Modules & Verify /dev/kvm, /dev/vhost-vsock, /dev/fuse
# ------------------------------------------------------------------------------
modprobe erofs 2>/dev/null || true
modprobe overlay 2>/dev/null || true
modprobe tun 2>/dev/null || true
modprobe fuse 2>/dev/null || true
modprobe loop max_loop=1024 2>/dev/null || true
modprobe nf_tables 2>/dev/null || true
modprobe nf_conntrack hashsize=262144 2>/dev/null || true
modprobe kvm 2>/dev/null || true
modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null || true
modprobe vhost_vsock 2>/dev/null || true

[[ -e /dev/kvm ]] && chmod 0666 /dev/kvm || warn "/dev/kvm not found!"
[[ -e /dev/vhost-vsock ]] && chmod 0666 /dev/vhost-vsock || warn "/dev/vhost-vsock not found!"
[[ -e /dev/fuse ]] && chmod 0666 /dev/fuse || true
sed -i 's/^#user_allow_other/user_allow_other/' /etc/fuse.conf 2>/dev/null || echo "user_allow_other" >> /etc/fuse.conf

# ------------------------------------------------------------------------------
# 4. Sysctl & AppArmor Profile
# ------------------------------------------------------------------------------
cp -f "${DEPLOY_DIR}/config/99-stratabox-edge.conf" /etc/sysctl.d/99-stratabox-edge.conf
cat >> /etc/sysctl.d/99-stratabox-edge.conf <<'EOF'

# High-density RL replay overrides
vm.swappiness = 80
vm.overcommit_memory = 1
vm.max_map_count = 1048576
fs.inotify.max_user_instances = 65536
fs.inotify.max_user_watches = 1048576
kernel.pid_max = 4194304
net.ipv4.ip_local_port_range = 10240 65000
EOF
sysctl --system >/dev/null 2>&1 || true
if [[ -f /sys/module/nf_conntrack/parameters/hashsize ]]; then
  echo 262144 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
fi

if command -v apparmor_parser >/dev/null 2>&1; then
  cp -f "${DEPLOY_DIR}/config/stratabox-sandbox.apparmor" /etc/apparmor.d/stratabox-sandbox
  apparmor_parser -r -W /etc/apparmor.d/stratabox-sandbox || true
fi

# ------------------------------------------------------------------------------
# 5. Install StrataBox, Firecracker, Jailer, vmlinux, and node_exporter
# ------------------------------------------------------------------------------
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-daemon"        /usr/local/bin/stratabox-daemon
install -m 0755 "${DEPLOY_DIR}/bin/stratabox"               /usr/local/bin/stratabox
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-agent"         /usr/local/bin/stratabox-agent
install -m 0755 "${DEPLOY_DIR}/firecracker/firecracker"     /usr/local/bin/firecracker

for fc_dst in /var/lib/stratabox/store/firecracker /var/lib/stratabox/runtime/var/firecracker; do
  mkdir -p "${fc_dst}/modules"
  install -m 0755 "${DEPLOY_DIR}/firecracker/jailer"      "${fc_dst}/jailer"
  install -m 0644 "${DEPLOY_DIR}/firecracker/vmlinux"     "${fc_dst}/vmlinux"
  install -m 0644 "${DEPLOY_DIR}/firecracker/modules.txt" "${fc_dst}/modules.txt"
  cp -a "${DEPLOY_DIR}/firecracker/modules/."             "${fc_dst}/modules/"
done

if ! command -v node_exporter >/dev/null 2>&1; then
  NE_VER="1.8.2"
  curl -fsSL "https://github.com/prometheus/node_exporter/releases/download/v${NE_VER}/node_exporter-${NE_VER}.linux-amd64.tar.gz" -o /tmp/ne.tar.gz
  tar -xzf /tmp/ne.tar.gz -C /tmp
  install -m 0755 "/tmp/node_exporter-${NE_VER}.linux-amd64/node_exporter" /usr/local/bin/node_exporter
  rm -rf /tmp/ne.tar.gz "/tmp/node_exporter-${NE_VER}.linux-amd64"
fi

cat > /etc/systemd/system/node_exporter.service <<'EOF'
[Unit]
Description=Prometheus Node Exporter
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/node_exporter --web.listen-address=:9100
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

# ------------------------------------------------------------------------------
# 6. Configure & Start stratabox-edge.service
# ------------------------------------------------------------------------------
cat > /etc/systemd/system/stratabox-edge.service <<EOF
[Unit]
Description=StrataBox Edge Runtime (${EDGE_ID})
After=network-online.target remote-fs.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/var/lib/stratabox/runtime
Environment=RUST_LOG=info
Environment=STRATABOX_LOG_FORMAT=json
Environment=STRATABOX_AGENT_BIN=/usr/local/bin/stratabox-agent
Environment=STRATABOX_FIRECRACKER_KERNEL=/var/lib/stratabox/store/firecracker/vmlinux
Environment=STRATABOX_FIRECRACKER_MODULES_DIR=/var/lib/stratabox/store/firecracker/modules
Environment=STRATABOX_CCACHE_DIR=/var/lib/stratabox/store/compile-cache
Environment=STRATABOX_VM_IMAGE_ALLOWLIST_DIRS=/var/lib/stratabox/store/vm-images:/mnt/shared-3fs/vm-images
ExecStart=/usr/local/bin/stratabox-daemon --log-format json edge \\
  --edge-id ${EDGE_ID} \\
  --listen 0.0.0.0:${EDGE_PORT} \\
  --public-endpoint http://${EDGE_INTERNAL_IP}:${EDGE_PORT} \\
  --work-dir /var/lib/stratabox/runtime \\
  --shared-3fs-dir /mnt/shared-3fs \\
  --base-erofs /var/lib/stratabox/store/images/base-default.erofs \\
  --agent-bin /usr/local/bin/stratabox-agent \\
  --firecracker-jailer-mode ${EDGE_FIRECRACKER_JAILER_MODE} \\
  --firecracker-jailer-bin /var/lib/stratabox/store/firecracker/jailer \\
  --firecracker-chroot-base /var/lib/stratabox/store/jl \\
  --max-sandboxes ${EDGE_MAX_SANDBOXES} \\
  --memory-mb ${EDGE_MEMORY_MB} \\
  --cpu-cores ${EDGE_CPU_CORES} \\
  --pids-max ${EDGE_PIDS_MAX} \\
  --ready-file /run/stratabox-edge-ready.json
LimitNOFILE=1048576
LimitNPROC=infinity
LimitMEMLOCK=infinity
TasksMax=infinity
Delegate=yes
OOMScoreAdjust=-500
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now node_exporter.service
systemctl enable stratabox-edge.service
systemctl restart stratabox-edge.service

for _ in $(seq 1 45); do
  if curl -fsS "http://127.0.0.1:${EDGE_PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "http://127.0.0.1:${EDGE_PORT}/healthz" >/dev/null || {
  journalctl -u stratabox-edge.service -n 50 --no-pager >&2 || true
  die "stratabox-edge failed to pass /healthz!"
}

# Verify `stratabox doctor` reports 0 FAILs
DOC_JSON="$(cd /var/lib/stratabox/runtime && \
  STRATABOX_AGENT_BIN=/usr/local/bin/stratabox-agent \
  STRATABOX_FIRECRACKER_KERNEL=/var/lib/stratabox/store/firecracker/vmlinux \
  STRATABOX_FIRECRACKER_JAILER=/var/lib/stratabox/store/firecracker/jailer \
  /usr/local/bin/stratabox doctor --json)"
FAIL_CNT="$(echo "${DOC_JSON}" | jq -r '[.checks[] | select(.status == "fail" or .status == "FAIL")] | length')"
if [[ "${FAIL_CNT}" -ne 0 ]]; then
  echo "${DOC_JSON}" | jq . >&2
  die "stratabox doctor reported ${FAIL_CNT} failed check(s) on ${EDGE_ID}!"
fi

log "Edge ${EDGE_ID} READY on ${EDGE_INTERNAL_IP}:${EDGE_PORT} (kernel=$(uname -r), doctor_fails=0)."
