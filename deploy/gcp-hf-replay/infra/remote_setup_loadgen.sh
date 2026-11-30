#!/usr/bin/env bash
# ==============================================================================
# remote_setup_loadgen.sh
# Configures sbx-hf-loadgen:
#   - RAID-0 XFS over 2x375 GiB Local NVMe SSDs at /mnt/nvme
#   - NFSv4 server exporting /mnt/shared-3fs/{layers,snapshots,vm-images,fuse-blobs}
#   - Docker Engine with /mnt/nvme/docker data-root + https://mirror.gcr.io mirror
#   - StrataBox CLI/daemon/agent + erofs-utils
#   - Python 3 venv (/opt/stratabox-hf/venv) with HF datasets + stratabox-sdk-python
#   - Prometheus (:9090, 2s scrape) + node_exporter (:9100)
# ==============================================================================
set -euo pipefail

DEPLOY_DIR="/opt/stratabox-deploy"
CTRL_INTERNAL_IP="${CTRL_INTERNAL_IP:-}"
LOADGEN_INTERNAL_IP="${LOADGEN_INTERNAL_IP:-127.0.0.1}"
CONTROL_PORT="${CONTROL_PORT:-18080}"
EDGE_PORT="${EDGE_PORT:-19001}"
EDGE_TARGETS_CSV="${EDGE_TARGETS_CSV:-}"

log() { printf '[setup-loadgen] %s\n' "$*"; }
die() { printf '[setup-loadgen] FATAL: %s\n' "$*" >&2; exit 1; }

[[ -n "${CTRL_INTERNAL_IP}" ]] || die "CTRL_INTERNAL_IP is empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  python3 python3-venv python3-pip python3-dev \
  nfs-kernel-server docker.io erofs-utils xfsprogs mdadm \
  curl jq git zstd ca-certificates procps

# ------------------------------------------------------------------------------
# 1. Mount 2x375 GiB Local NVMe SSDs as RAID-0 XFS at /mnt/nvme (fallback: /)
# ------------------------------------------------------------------------------
DATA_BASE="/var/lib/stratabox-loadgen-data"
SSD0="/dev/disk/by-id/google-local-nvme-ssd-0"
SSD1="/dev/disk/by-id/google-local-nvme-ssd-1"

if [[ -b "${SSD0}" ]]; then
  mkdir -p /mnt/nvme
  if ! mountpoint -q /mnt/nvme; then
    if [[ -b "${SSD1}" ]]; then
      if [[ ! -b /dev/md0 ]]; then
        log "Creating RAID-0 /dev/md0 over ${SSD0} + ${SSD1} (750 GiB)..."
        mdadm --create /dev/md0 --level=0 --raid-devices=2 --force --run "${SSD0}" "${SSD1}"
      fi
      NVME_DEV="/dev/md0"
    else
      NVME_DEV="${SSD0}"
    fi
    if ! blkid "${NVME_DEV}" >/dev/null 2>&1; then
      mkfs.xfs -f -m crc=1,finobt=1,reflink=1 -n ftype=1 "${NVME_DEV}" >/dev/null
    fi
    mount -o noatime,nodiratime "${NVME_DEV}" /mnt/nvme
  fi
  DATA_BASE="/mnt/nvme"
fi

mkdir -p \
  "${DATA_BASE}/shared-3fs/layers" \
  "${DATA_BASE}/shared-3fs/multidev" \
  "${DATA_BASE}/shared-3fs/snapshots" \
  "${DATA_BASE}/shared-3fs/vm-images" \
  "${DATA_BASE}/shared-3fs/fuse-blobs" \
  "${DATA_BASE}/docker" \
  "${DATA_BASE}/hf-cache" \
  "${DATA_BASE}/var-tmp" \
  /mnt/shared-3fs

if ! mountpoint -q /mnt/shared-3fs; then
  mount --bind "${DATA_BASE}/shared-3fs" /mnt/shared-3fs
fi
if [[ "${DATA_BASE}" == "/mnt/nvme" ]] && ! mountpoint -q /var/tmp; then
  mount --bind "${DATA_BASE}/var-tmp" /var/tmp
  chmod 1777 /var/tmp
fi
chmod 0777 /mnt/shared-3fs /mnt/shared-3fs/layers /mnt/shared-3fs/multidev /mnt/shared-3fs/snapshots /mnt/shared-3fs/vm-images /mnt/shared-3fs/fuse-blobs

# ------------------------------------------------------------------------------
# 2. Configure NFSv4 Server for /mnt/shared-3fs (32 RPC threads)
# ------------------------------------------------------------------------------
if grep -q '^RPCNFSDCOUNT=' /etc/default/nfs-kernel-server 2>/dev/null; then
  sed -i 's/^RPCNFSDCOUNT=.*/RPCNFSDCOUNT=32/' /etc/default/nfs-kernel-server
else
  echo 'RPCNFSDCOUNT=32' >> /etc/default/nfs-kernel-server
fi

cat > /etc/exports <<'EOF'
/mnt/shared-3fs 10.0.0.0/8(rw,async,no_subtree_check,no_root_squash)
EOF
exportfs -ra
systemctl enable --now nfs-kernel-server
systemctl restart nfs-kernel-server

# ------------------------------------------------------------------------------
# 3. Configure Docker Engine on NVMe + Google mirror.gcr.io to avoid 429s
# ------------------------------------------------------------------------------
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<EOF
{
  "data-root": "${DATA_BASE}/docker",
  "registry-mirrors": ["https://mirror.gcr.io"],
  "max-concurrent-downloads": 10
}
EOF
systemctl enable --now docker
systemctl restart docker

# ------------------------------------------------------------------------------
# 4. High-concurrency TCP / FD sysctl tuning
# ------------------------------------------------------------------------------
cat > /etc/sysctl.d/99-stratabox-loadgen.conf <<'EOF'
fs.file-max = 2097152
fs.nr_open = 2097152
net.core.somaxconn = 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 10240 65000
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
EOF
sysctl --system >/dev/null 2>&1 || true

cat > /etc/security/limits.d/99-stratabox-nofile.conf <<'EOF'
* soft nofile 262144
* hard nofile 262144
root soft nofile 262144
root hard nofile 262144
EOF

# ------------------------------------------------------------------------------
# 5. Install StrataBox binaries + Python HF Replay venv + SDK
# ------------------------------------------------------------------------------
install -m 0755 "${DEPLOY_DIR}/bin/stratabox"        /usr/local/bin/stratabox
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-daemon" /usr/local/bin/stratabox-daemon
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-agent"  /usr/local/bin/stratabox-agent

mkdir -p /opt/stratabox-hf/results
if [[ "${DATA_BASE}" == "/mnt/nvme" ]]; then
  mkdir -p "${DATA_BASE}/loadgen/results"
  ln -sfn "${DATA_BASE}/loadgen" /opt/stratabox-loadgen
else
  mkdir -p /opt/stratabox-loadgen/results
fi
if [[ -d "${DEPLOY_DIR}/hf-replay" ]]; then
  cp -f "${DEPLOY_DIR}/hf-replay/"*.py /opt/stratabox-loadgen/
  chmod +x /opt/stratabox-loadgen/*.py || true
fi
if [[ ! -d /opt/stratabox-hf/venv ]]; then
  log "Creating Python venv at /opt/stratabox-hf/venv..."
  python3 -m venv /opt/stratabox-hf/venv
fi
/opt/stratabox-hf/venv/bin/pip install -q --upgrade pip wheel setuptools
/opt/stratabox-hf/venv/bin/pip install -q \
  aiohttp httpx datasets huggingface_hub pyarrow fsspec pandas tqdm pyyaml requests
if [[ -d "${DEPLOY_DIR}/stratabox-sdk-python" ]]; then
  /opt/stratabox-hf/venv/bin/pip install -q -e "${DEPLOY_DIR}/stratabox-sdk-python"
fi
ln -sfn /opt/stratabox-hf/venv /opt/stratabox-loadgen/venv

cat > /etc/profile.d/stratabox-hf.sh <<EOF
export HF_HOME="${DATA_BASE}/hf-cache"
export STRATABOX_CONTROL_URL="http://${CTRL_INTERNAL_IP}:${CONTROL_PORT}"
export STRATABOX_TOKEN="${STRATABOX_ROOT_TOKEN:-stratabox-hf-replay-token}"
export STRATABOX_SHARED_3FS_DIR="/mnt/shared-3fs"
EOF

# ------------------------------------------------------------------------------
# 6. Install node_exporter (:9100) + Prometheus (:9090, 2s scrape)
# ------------------------------------------------------------------------------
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

if ! command -v prometheus >/dev/null 2>&1; then
  PROM_VER="2.55.1"
  log "Installing Prometheus v${PROM_VER}..."
  curl -fsSL "https://github.com/prometheus/prometheus/releases/download/v${PROM_VER}/prometheus-${PROM_VER}.linux-amd64.tar.gz" -o /tmp/prom.tar.gz
  tar -xzf /tmp/prom.tar.gz -C /tmp
  install -m 0755 "/tmp/prometheus-${PROM_VER}.linux-amd64/prometheus" /usr/local/bin/prometheus
  install -m 0755 "/tmp/prometheus-${PROM_VER}.linux-amd64/promtool"   /usr/local/bin/promtool
  rm -rf /tmp/prom.tar.gz "/tmp/prometheus-${PROM_VER}.linux-amd64"
fi

mkdir -p /etc/prometheus "${DATA_BASE}/prometheus"
ln -sfn "${DATA_BASE}/prometheus" /var/lib/prometheus

{
  cat <<EOF
global:
  scrape_interval: 2s
  evaluation_interval: 2s

scrape_configs:
  - job_name: 'stratabox-control'
    metrics_path: /metrics
    static_configs:
      - targets: ['${CTRL_INTERNAL_IP}:${CONTROL_PORT}']
        labels:
          role: 'control'

  - job_name: 'stratabox-edge'
    metrics_path: /metrics
    static_configs:
EOF
  IFS=',' read -ra EDGES <<< "${EDGE_TARGETS_CSV}"
  for entry in "${EDGES[@]}"; do
    eid="${entry%%=*}"
    eip="${entry#*=}"
    cat <<EOF
      - targets: ['${eip}:${EDGE_PORT}']
        labels:
          edge_id: '${eid}'
          role: 'edge'
EOF
  done

  cat <<EOF

  - job_name: 'node-exporter'
    static_configs:
      - targets: ['${CTRL_INTERNAL_IP}:9100']
        labels:
          node: 'ctrl'
          role: 'control'
      - targets: ['${LOADGEN_INTERNAL_IP}:9100']
        labels:
          node: 'loadgen'
          role: 'loadgen'
EOF
  for entry in "${EDGES[@]}"; do
    eid="${entry%%=*}"
    eip="${entry#*=}"
    cat <<EOF
      - targets: ['${eip}:9100']
        labels:
          node: '${eid}'
          role: 'edge'
EOF
  done
} > /etc/prometheus/prometheus.yml

cat > /etc/systemd/system/prometheus.service <<'EOF'
[Unit]
Description=Prometheus Monitoring Server
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/prometheus \
  --config.file=/etc/prometheus/prometheus.yml \
  --storage.tsdb.path=/var/lib/prometheus \
  --storage.tsdb.retention.time=7d \
  --web.listen-address=0.0.0.0:9090
LimitNOFILE=65536
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now node_exporter.service
systemctl enable --now prometheus.service
systemctl restart prometheus.service

for _ in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:9090/-/ready" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

df -h /mnt/shared-3fs
log "LoadGen + NFSv4 (/mnt/shared-3fs) + Docker (mirror.gcr.io) + Prometheus (:9090) READY."
