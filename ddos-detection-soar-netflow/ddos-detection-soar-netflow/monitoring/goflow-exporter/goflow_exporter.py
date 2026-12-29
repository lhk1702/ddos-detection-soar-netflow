import subprocess
import json
import logging
from prometheus_client import start_http_server, Counter, Gauge

# Cấu hình logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

# Định nghĩa các Metric Prometheus
# Chúng ta dùng Counter cho Bytes và Packets
FLOW_BYTES = Counter('goflow_bytes_total', 'Total bytes', ['src_ip', 'dst_ip', 'proto', 'dst_port'])
FLOW_PACKETS = Counter('goflow_packets_total', 'Total packets', ['src_ip', 'dst_ip', 'proto', 'dst_port'])

def process_logs():
    logging.info("Bắt đầu đọc log từ goflow2...")
    
    # Chạy lệnh docker logs -f để theo dõi log liên tục
    cmd = ["docker", "logs", "-f", "--tail", "0", "goflow2"]
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    
    for line in iter(process.stdout.readline, ''):
        try:
            line = line.strip()
            # Bỏ qua các dòng không phải JSON (ví dụ log khởi động của goflow2)
            if not line.startswith('{'):
                continue
                
            data = json.loads(line)
            
            # Trích xuất thông tin từ JSON của goflow2
            src_ip = data.get('src_addr')
            dst_ip = data.get('dst_addr')
            proto = data.get('proto') # 6 = TCP, 17 = UDP
            dst_port = data.get('dst_port')
            bytes_count = data.get('bytes', 0)
            packets_count = data.get('packets', 0)
            
            # Nếu là giao thức TCP/UDP thì mới lấy port, ICMP thì port = 0
            if dst_port is None:
                dst_port = 0
                
            if src_ip and dst_ip:
                # Cập nhật metrics
                FLOW_BYTES.labels(src_ip=src_ip, dst_ip=dst_ip, proto=proto, dst_port=str(dst_port)).inc(bytes_count)
                FLOW_PACKETS.labels(src_ip=src_ip, dst_ip=dst_ip, proto=proto, dst_port=str(dst_port)).inc(packets_count)
                
        except json.JSONDecodeError:
            pass
        except Exception as e:
            logging.error(f"Lỗi xử lý dòng log: {e}")

if __name__ == '__main__':
    # Khởi chạy HTTP Server để Prometheus có thể scrape ở cổng 8000
    start_http_server(8000)
    logging.info("Custom Exporter đang chạy tại http://0.0.0.0:8000/metrics")
    
    # Bắt đầu luồng đọc log
    process_logs()
