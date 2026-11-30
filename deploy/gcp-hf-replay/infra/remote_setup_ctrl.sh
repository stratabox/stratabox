#!/usr/bin/env bash
# ==============================================================================
# remote_setup_ctrl.sh
# Configures sbx-hf-ctrl:
#   - Mounts shared NFSv4 /mnt/shared-3fs from LoadGen
#   - High-concurrency TCP / FD sysctl tuning
#   - Installs stratabox, stratabox-daemon, stratabox-agent, and node_exporter
#   - Starts stratabox-control.service with all 5 Edge seed URLs
# ==============================================================================
set -euo pipefail

DEPLOY_DIR="/opt/stratabox-deploy"
CONTROL_PORT="${CONTROL_PORT:-18080}"
STRATABOX_ROOT_TOKEN="${STRATABOX_ROOT_TOKEN:-stratabox-hf-replay-token}"
CONTROL_POLL_INTERVAL_MS="${CONTROL_POLL_INTERVAL_MS:-500}"
CONTROL_PLACEMENT_K="${CONTROL_PLACEMENT_K:-2}"
SEED_EDGES_CSV="${SEED_EDGES_CSV:-}"
LOADGEN_INTERNAL_IP="${LOADGEN_INTERNAL_IP:-}"

log() { printf '[setup-ctrl] %s\n' "$*"; }
die() { printf '[setup-ctrl] FATAL: %s\n' "$*" >&2; exit 1; }

[[ -n "${SEED_EDGES_CSV}" ]] || die "SEED_EDGES_CSV is empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends curl jq ca-certificates nfs-common

if [[ -n "${LOADGEN_INTERNAL_IP}" ]]; then
  mkdir -p /mnt/shared-3fs
  if ! mountpoint -q /mnt/shared-3fs; then
    mount -t nfs4 -o rw,noatime,nodiratime,rsize=262144,wsize=262144,hard,timeo=600,retrans=2 \
      "${LOADGEN_INTERNAL_IP}:/mnt/shared-3fs" /mnt/shared-3fs
  fi
fi

cat > /etc/sysctl.d/99-stratabox-control.conf <<'EOF'
fs.file-max = 2097152
fs.nr_open = 2097152
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65535
net.ipv4.tcp_max_syn_backlog = 32768
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 10240 65000
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
sysctl --system >/dev/null 2>&1 || true

install -m 0755 "${DEPLOY_DIR}/bin/stratabox-daemon" /usr/local/bin/stratabox-daemon
install -m 0755 "${DEPLOY_DIR}/bin/stratabox"        /usr/local/bin/stratabox
install -m 0755 "${DEPLOY_DIR}/bin/stratabox-agent"  /usr/local/bin/stratabox-agent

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

SEED_FLAGS=""
IFS=',' read -ra SEED_LIST <<< "${SEED_EDGES_CSV}"
for url in "${SEED_LIST[@]}"; do
  SEED_FLAGS+=" --seed-edge ${url}"
done

cat > /etc/systemd/system/stratabox-control.service <<EOF
[Unit]
Description=StrataBox Stateless Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=RUST_LOG=info
Environment=STRATABOX_LOG_FORMAT=json
ExecStart=/usr/local/bin/stratabox-daemon --log-format json control \\
  --listen 0.0.0.0:${CONTROL_PORT} \\
  --root-token ${STRATABOX_ROOT_TOKEN} \\
  --poll-interval-ms ${CONTROL_POLL_INTERVAL_MS} \\
  --placement-k ${CONTROL_PLACEMENT_K} \\
  --ready-file /run/stratabox-control-ready.json \\
  ${SEED_FLAGS}
LimitNOFILE=1048576
LimitNPROC=infinity
TasksMax=infinity
OOMScoreAdjust=-500
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now node_exporter.service
systemctl restart stratabox-control.service

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${CONTROL_PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "http://127.0.0.1:${CONTROL_PORT}/healthz" >/dev/null || die "stratabox-control failed /healthz!"

sleep 2
log "Control Plane READY on :${CONTROL_PORT} with ${#SEED_LIST[@]} seed Edge(s)."
