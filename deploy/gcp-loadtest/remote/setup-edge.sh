#!/usr/bin/env bash
# ==============================================================================
# remote/setup-edge.sh
# Runs as root on each GCP Spot Edge VM:
#   - (--kernel-only) Installs Ubuntu 24.04 HWE kernel (6.14+) if running < 6.12
#   - Formats & mounts GCP Local NVMe SSD to /var/lib/stratabox (ext4, high inode)
#   - Creates NVMe swapfile + enables zswap (zstd/zsmalloc) for Container pause()
#   - Loads kernel modules (erofs, overlay, tun, fuse, loop, nf_tables, kvm, ...)
#   - Installs 99-stratabox-edge.conf sysctl + AppArmor stratabox-sandbox profile
#   - Installs binaries, Firecracker v1.18.0 + jailer + vmlinux + guest .ko
#   - Installs & starts node_exporter + stratabox-edge.service
#   - Runs `stratabox doctor` verification
# ==============================================================================
set -euo pipefail

DEPLOY_DIR="/opt/stratabox-deploy"
KERNEL_ONLY=0
if [[ "${1:-}" == "--kernel-only" ]]; then
  KERNEL_ONLY=1
fi

log()  { printf '[setup-edge:%s] %s\n' "$(hostname -s)" "$*"; }
warn() { printf '[setup-edge:%s] WARN: %s\n' "$(hostname -s)" "$*" >&2; }
die()  { printf '[setup-edge:%s] FATAL: %s\n' "$(hostname -s)" "$*" >&2; exit 1; }

# ------------------------------------------------------------------------------
# Mode A: Optional HWE Kernel Upgrade Check (Linux < 6.12 -> 6.14+)
# ------------------------------------------------------------------------------
KREL="$(uname -r)"
KMAJ="${KREL%%.*}"
KREST="${KREL#*.}"
KMIN="${KREST%%[^0-9]*}"

if [[ "${KERNEL_ONLY}" -eq 1 ]]; then
  if [[ "${KMAJ}" -gt 6 || ( "${KMAJ}" -eq 6 && "${KMIN}" -ge 12 ) ]]; then
    log "Kernel ${KREL} already >= 6.12 (loop-free EROFS ready)."
    exit 0
  fi
  log "Kernel ${KREL} < 6.12; installing linux-generic-hwe-24.04 for Linux 6.14+..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq linux-generic-hwe-24.04 linux-modules-extra-gcp || \
    apt-get install -y -qq linux-generic-hwe-24.04
  touch /run/stratabox-needs-reboot
  log "HWE kernel installed; marked /run/stratabox-needs-reboot."
  exit 0
fi

EDGE_ID="${EDGE_ID:-edge-01}"
EDGE_INTERNAL_IP="${EDGE_INTERNAL_IP:-$(hostname -I | awk '{print $1}')}"
EDGE_PORT="${EDGE_PORT:-19001}"
EDGE_MAX_SANDBOXES="${EDGE_MAX_SANDBOXES:-256}"
EDGE_MEMORY_MB="${EDGE_MEMORY_MB:-110000}"
EDGE_CPU_CORES="${EDGE_CPU_CORES:-$(nproc)}"
EDGE_PIDS_MAX="${EDGE_PIDS_MAX:-256}"
EDGE_SWAP_GB="${EDGE_SWAP_GB:-32}"
EDGE_FIRECRACKER_JAILER_MODE="${EDGE_FIRECRACKER_JAILER_MODE:-auto}"

log "Configuring Edge node '${EDGE_ID}' (ip=${EDGE_INTERNAL_IP}, kernel=${KREL}, max_sandboxes=${EDGE_MAX_SANDBOXES}, mem=${EDGE_MEMORY_MB}MiB)..."

# ------------------------------------------------------------------------------
# 1. Host Packages
# ------------------------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  apparmor apparmor-utils erofs-utils e2fsprogs xfsprogs nftables iproute2 util-linux jq curl python3 ca-certificates qemu-system-x86 qemu-utils

# ------------------------------------------------------------------------------
# 2. Local NVMe SSD -> /var/lib/stratabox + NVMe Swap + zswap
# ------------------------------------------------------------------------------
STORE_ROOT="/var/lib/stratabox"
mkdir -p "${STORE_ROOT}"

NVME_DEV=""
if [[ -b /dev/disk/by-id/google-local-nvme-ssd-0 ]]; then
  NVME_DEV="$(readlink -f /dev/disk/by-id/google-local-nvme-ssd-0)"
elif [[ -b /dev/nvme0n1 ]] && ! findmnt -n /dev/nvme0n1 >/dev/null 2>&1; then
  # Verify it is not the boot disk
  ROOT_SRC="$(findmnt -no SOURCE /)"
  if [[ "${ROOT_SRC}" != /dev/nvme0n1* ]]; then
    NVME_DEV="/dev/nvme0n1"
  fi
fi

if [[ -n "${NVME_DEV}" ]]; then
  if ! findmnt -n "${STORE_ROOT}" >/dev/null 2>&1; then
    if ! blkid "${NVME_DEV}" >/dev/null 2>&1; then
      log "Formatting Local NVMe SSD ${NVME_DEV} as ext4 (high-inode -i 8192 for sandbox upperdirs)..."
      mkfs.ext4 -F -m 1 -i 8192 -O dir_index "${NVME_DEV}" >/dev/null
    fi
    log "Mounting ${NVME_DEV} -> ${STORE_ROOT}"
    mount -o noatime,nodiratime,discard,barrier=0 "${NVME_DEV}" "${STORE_ROOT}"
    if ! grep -Fq "${STORE_ROOT}" /etc/fstab; then
      echo "${NVME_DEV} ${STORE_ROOT} ext4 noatime,nodiratime,discard,nofail 0 2" >> /etc/fstab
    fi
  else
    log "${STORE_ROOT} already mounted ($(findmnt -no SOURCE,FSTYPE "${STORE_ROOT}"))."
  fi
else
  warn "No unmounted Local NVMe SSD detected; falling back to boot disk for ${STORE_ROOT}."
fi

# Dedicated NVMe swap file for Container pause()/resume() memory reclamation
SWAP_FILE="${STORE_ROOT}/swapfile"
if [[ "${EDGE_SWAP_GB}" -gt 0 ]] && ! swapon --show=NAME --noheadings | grep -Fq "${SWAP_FILE}"; then
  log "Provisioning ${EDGE_SWAP_GB} GiB NVMe swapfile at ${SWAP_FILE}..."
  fallocate -l "${EDGE_SWAP_GB}G" "${SWAP_FILE}" || dd if=/dev/zero of="${SWAP_FILE}" bs=1M count="$((EDGE_SWAP_GB * 1024))" status=none
  chmod 0600 "${SWAP_FILE}"
  mkswap "${SWAP_FILE}" >/dev/null
  swapon -p 100 "${SWAP_FILE}"
  if ! grep -Fq "${SWAP_FILE}" /etc/fstab; then
    echo "${SWAP_FILE} none swap sw,pri=100,nofail 0 0" >> /etc/fstab
  fi
fi

# Enable zswap (compressed RAM cache ahead of NVMe swap)
if [[ -d /sys/module/zswap/parameters ]]; then
  echo 1        > /sys/module/zswap/parameters/enabled          2>/dev/null || true
  echo zstd     > /sys/module/zswap/parameters/compressor       2>/dev/null || true
  echo zsmalloc > /sys/module/zswap/parameters/zpool            2>/dev/null || true
  echo 25       > /sys/module/zswap/parameters/max_pool_percent 2>/dev/null || true
  echo 1        > /sys/module/zswap/parameters/shrinker_enabled 2>/dev/null || true
fi

# Same-filesystem layout (store + firecracker + jailer chroot base < 38B + runtime work_dir)
STORE_DIR="${STORE_ROOT}/store"
FC_DIR="${STORE_DIR}/firecracker"
JAILER_BASE="${STORE_DIR}/jl"
RUNTIME_DIR="${STORE_ROOT}/runtime"
mkdir -p "${STORE_DIR}" "${FC_DIR}/modules" "${JAILER_BASE}" "${RUNTIME_DIR}"
chmod 0755 "${STORE_ROOT}" "${STORE_DIR}" "${FC_DIR}" "${JAILER_BASE}" "${RUNTIME_DIR}"

# ------------------------------------------------------------------------------
# 3. Kernel Modules & Nested KVM Verification
# ------------------------------------------------------------------------------
mkdir -p /etc/modules-load.d /etc/modprobe.d
cat > /etc/modules-load.d/stratabox.conf <<'EOF'
erofs
overlay
tun
fuse
loop
nf_tables
nf_conntrack
kvm
vhost_vsock
EOF
echo "options nf_conntrack hashsize=262144" > /etc/modprobe.d/stratabox-conntrack.conf
echo "options loop max_loop=1024" > /etc/modprobe.d/stratabox-loop.conf

for m in erofs overlay tun fuse loop nf_tables nf_conntrack kvm vhost_vsock; do
  modprobe "${m}" 2>/dev/null || warn "modprobe ${m} skipped (may be built-in)"
done
modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null || warn "kvm_intel/kvm_amd not loaded"

if [[ -c /dev/kvm ]]; then
  chmod 0666 /dev/kvm
  log "Nested KVM verified: /dev/kvm is present and accessible."
else
  die "/dev/kvm is missing! Ensure VM was created from nested-KVM image on an n2/n2d/c2/c2d machine."
fi
if [[ -c /dev/vhost-vsock ]]; then
  chmod 0666 /dev/vhost-vsock
fi

# ------------------------------------------------------------------------------
# 4. Production Sysctl & AppArmor Profile
# ------------------------------------------------------------------------------
install -m 0644 "${DEPLOY_DIR}/config/99-stratabox-edge.conf" /etc/sysctl.d/99-stratabox-edge.conf
sysctl --system >/dev/null 2>&1 || true

if [[ -r /sys/kernel/security/apparmor/profiles ]]; then
  AA_ABI="abi <abi/3.0>,"
  if [[ -e /etc/apparmor.d/abi/5.0 ]]; then
    AA_ABI="abi <abi/5.0>,"
  elif [[ -e /etc/apparmor.d/abi/4.0 ]]; then
    AA_ABI="abi <abi/4.0>,"
  fi
  sed "s|^abi <abi/[0-9.]*>,|${AA_ABI}|" "${DEPLOY_DIR}/config/stratabox-sandbox.apparmor" > /etc/apparmor.d/stratabox-sandbox
  chmod 0644 /etc/apparmor.d/stratabox-sandbox
  apparmor_parser -r /etc/apparmor.d/stratabox-sandbox
  log "AppArmor profile stratabox-sandbox loaded (${AA_ABI})."
fi

# ------------------------------------------------------------------------------
# 5. Install StrataBox Binaries & Firecracker Artifacts
# ------------------------------------------------------------------------------
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-daemon" /usr/local/bin/stratabox-daemon
install -m 0755 "${DEPLOY_DIR}/bin/stratabox"        /usr/local/bin/stratabox
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-agent"  /usr/local/bin/stratabox-agent

install -m 0755 "${DEPLOY_DIR}/firecracker/firecracker" /usr/local/bin/firecracker
install -m 0755 "${DEPLOY_DIR}/firecracker/jailer"      "${FC_DIR}/jailer"
install -m 0644 "${DEPLOY_DIR}/firecracker/vmlinux"     "${FC_DIR}/vmlinux"
install -m 0644 "${DEPLOY_DIR}/firecracker/modules.txt" "${FC_DIR}/modules.txt"
cp -af "${DEPLOY_DIR}/firecracker/modules/." "${FC_DIR}/modules/"
chmod 0644 "${FC_DIR}/modules/"*.ko 2>/dev/null || true

# ------------------------------------------------------------------------------
# 6. Install Prometheus node_exporter (:9100) for Host Telemetry
# ------------------------------------------------------------------------------
if ! command -v node_exporter >/dev/null 2>&1; then
  NE_VER="1.8.2"
  log "Installing prometheus node_exporter v${NE_VER}..."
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
# 7. Configure & Start stratabox-edge.service
# ------------------------------------------------------------------------------
cat > /etc/systemd/system/stratabox-edge.service <<EOF
[Unit]
Description=StrataBox Edge Compute Daemon (${EDGE_ID})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${STORE_ROOT}
Environment=RUST_LOG=info
Environment=STRATABOX_LOG_FORMAT=json
Environment=STRATABOX_AGENT_BIN=/usr/local/bin/stratabox-agent
Environment=STRATABOX_FIRECRACKER_KERNEL=${FC_DIR}/vmlinux
Environment=STRATABOX_FIRECRACKER_JAILER=${FC_DIR}/jailer
ExecStart=/usr/local/bin/stratabox-daemon --log-format json edge \\
  --edge-id ${EDGE_ID} \\
  --listen 0.0.0.0:${EDGE_PORT} \\
  --public-endpoint http://${EDGE_INTERNAL_IP}:${EDGE_PORT} \\
  --work-dir ${RUNTIME_DIR} \\
  --max-sandboxes ${EDGE_MAX_SANDBOXES} \\
  --memory-mb ${EDGE_MEMORY_MB} \\
  --cpu-cores ${EDGE_CPU_CORES} \\
  --pids-max ${EDGE_PIDS_MAX} \\
  --agent-bin /usr/local/bin/stratabox-agent \\
  --firecracker-jailer-mode ${EDGE_FIRECRACKER_JAILER_MODE} \\
  --firecracker-jailer-bin ${FC_DIR}/jailer \\
  --firecracker-chroot-base ${JAILER_BASE} \\
  --ready-file /run/stratabox-edge-ready.json
Delegate=yes
LimitNOFILE=1048576
LimitNPROC=infinity
TasksMax=infinity
OOMScoreAdjust=-500
Restart=on-failure
RestartSec=2
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now node_exporter.service
systemctl restart stratabox-edge.service

# Wait for Edge healthz
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${EDGE_PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "http://127.0.0.1:${EDGE_PORT}/healthz" >/dev/null || die "stratabox-edge failed health check! Check: journalctl -u stratabox-edge -n 50"

# Run host diagnostics
log "Running stratabox doctor on ${EDGE_ID}:"
STRATABOX_AGENT_BIN=/usr/local/bin/stratabox-agent \
STRATABOX_FIRECRACKER_KERNEL="${FC_DIR}/vmlinux" \
STRATABOX_FIRECRACKER_JAILER="${FC_DIR}/jailer" \
  /usr/local/bin/stratabox doctor || warn "stratabox doctor reported warnings/errors (inspect above)"

log "Edge '${EDGE_ID}' is READY at http://${EDGE_INTERNAL_IP}:${EDGE_PORT}"
