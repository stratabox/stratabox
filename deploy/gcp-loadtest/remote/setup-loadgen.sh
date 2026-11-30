#!/usr/bin/env bash
# ==============================================================================
# remote/setup-loadgen.sh
# Runs as root on stratabox-loadgen:
#   - Tunes high-concurrency HTTP client TCP ephemeral ports & FD limits
#   - Sets up Python 3 venv with aiohttp for high-concurrency burst loadgen
#   - Installs & starts Prometheus (:9090) scraping:
#       * stratabox-control (:18080/metrics)
#       * all stratabox-edge nodes (:19001/metrics)
#       * node_exporter (:9100/metrics) across control + all edges
# ==============================================================================
set -euo pipefail

DEPLOY_DIR="/opt/stratabox-deploy"
CTRL_INTERNAL_IP="${CTRL_INTERNAL_IP:-}"
CONTROL_PORT="${CONTROL_PORT:-18080}"
EDGE_PORT="${EDGE_PORT:-19001}"
EDGE_TARGETS_CSV="${EDGE_TARGETS_CSV:-}"

log() { printf '[setup-loadgen] %s\n' "$*"; }
die() { printf '[setup-loadgen] FATAL: %s\n' "$*" >&2; exit 1; }

[[ -n "${CTRL_INTERNAL_IP}" ]] || die "CTRL_INTERNAL_IP is empty."

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 python3-venv python3-pip curl jq ca-certificates

# High-concurrency load generator sysctl tuning
cat > /etc/sysctl.d/99-stratabox-loadgen.conf <<'EOF'
fs.file-max = 2097152
fs.nr_open = 2097152
net.core.somaxconn = 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 10240 65000
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
sysctl --system >/dev/null 2>&1 || true

# Install CLI binary for convenience
install -m 0755 "${DEPLOY_DIR}/bin/stratabox" /usr/local/bin/stratabox

# Install loadtest.py + Python venv
mkdir -p /opt/stratabox-loadgen/results
install -m 0755 "${DEPLOY_DIR}/remote/loadtest.py" /opt/stratabox-loadgen/loadtest.py

if [[ ! -d /opt/stratabox-loadgen/venv ]]; then
  log "Creating Python venv with aiohttp..."
  python3 -m venv /opt/stratabox-loadgen/venv
fi
/opt/stratabox-loadgen/venv/bin/pip install -q --upgrade pip aiohttp

# Install Prometheus for 2s-granularity cluster observability during bursts
if ! command -v prometheus >/dev/null 2>&1; then
  PROM_VER="2.55.1"
  log "Installing Prometheus v${PROM_VER}..."
  curl -fsSL "https://github.com/prometheus/prometheus/releases/download/v${PROM_VER}/prometheus-${PROM_VER}.linux-amd64.tar.gz" -o /tmp/prom.tar.gz
  tar -xzf /tmp/prom.tar.gz -C /tmp
  install -m 0755 "/tmp/prometheus-${PROM_VER}.linux-amd64/prometheus" /usr/local/bin/prometheus
  install -m 0755 "/tmp/prometheus-${PROM_VER}.linux-amd64/promtool"   /usr/local/bin/promtool
  rm -rf /tmp/prom.tar.gz "/tmp/prometheus-${PROM_VER}.linux-amd64"
fi

mkdir -p /etc/prometheus /var/lib/prometheus

# Render prometheus.yml dynamically from inventory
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
systemctl enable prometheus.service
systemctl restart prometheus.service

for _ in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:9090/-/ready" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

log "LoadGen & Prometheus (:9090) READY. Targets: ctrl=${CTRL_INTERNAL_IP}:${CONTROL_PORT}, edges=${#EDGES[@]}."
