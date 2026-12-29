#!/usr/bin/env bash
# Khởi chạy ngăn xếp giám sát bằng Docker trên máy Ubuntu (192.168.244.129 trong mô hình lab).
# Chạy từ thư mục gốc của repo:  bash monitoring/start-stack.sh
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Chép cấu hình vào các thư mục mà container sẽ mount
mkdir -p ~/prometheus/config ~/prometheus/data ~/alertmanager/config ~/alertmanager/data ~/grafana/data
cp "$REPO_DIR/monitoring/prometheus/prometheus.yml"    ~/prometheus/config/
cp "$REPO_DIR/monitoring/prometheus/alert-rules.yml"   ~/prometheus/config/
cp "$REPO_DIR/monitoring/alertmanager/alertmanager.yml" ~/alertmanager/config/
# Prometheus (user nobody) và Grafana (uid 472) cần quyền ghi vào thư mục dữ liệu
sudo chown -R 65534:65534 ~/prometheus/data ~/alertmanager/data
sudo chown -R 472:472 ~/grafana/data

# 1. XFlow Exporter (kênh 2: nhận NetFlow/IPFIX tại UDP 4739, mở metric HTTP 10053)
docker run -d --name xflow-exporter --restart always \
  -p 10053:10053 -p 4739:4739/udp \
  ghcr.io/umatare5/xflow-exporter:v0.13.1 \
  --collector.destinations --collector.tcp-flags

# 2. GoFlow2 (kênh 1: nhận NetFlow v9 tại UDP 2055, xuất log JSON)
docker run -d --name goflow2 --restart always \
  -p 2055:2055/udp \
  netsampler/goflow2:latest \
  -listen 'netflow://:2055' -format=json

# 3. Prometheus
docker run -d --name prometheus --restart always \
  -p 9090:9090 \
  -v ~/prometheus/config:/etc/prometheus \
  -v ~/prometheus/data:/prometheus \
  prom/prometheus

# 4. Alertmanager
docker run -d --name alertmanager --restart always \
  -p 9093:9093 \
  -v ~/alertmanager/config:/etc/alertmanager \
  -v ~/alertmanager/data:/alertmanager \
  prom/alertmanager

# 5. Grafana
docker run -d --name grafana --restart always \
  -p 3000:3000 \
  -v ~/grafana/data:/var/lib/grafana \
  grafana/grafana

docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'

echo
echo "Tiếp theo (hai tiến trình chạy trên máy host, mỗi tiến trình một cửa sổ terminal):"
echo "  python3 monitoring/goflow-exporter/goflow_exporter.py   # metric goflow_* tại cổng 8000"
echo "  python3 soar/soar_goflow.py                             # webhook SOAR tại cổng 5000"
