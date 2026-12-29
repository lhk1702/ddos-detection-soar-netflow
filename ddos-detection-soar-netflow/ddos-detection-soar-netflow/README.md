# Hệ thống giám sát và tự động giảm thiểu tấn công DDoS dựa trên NetFlow và Prometheus

> **EN:** An automated DDoS detection and mitigation lab for an enterprise network. Cisco routers (HSRP pair) export NetFlow, Prometheus evaluates adaptive-baseline alert rules, Alertmanager triggers a Python SOAR engine, and the engine pushes mitigation configs to the routers over SSH while notifying the operator through Telegram. Built and tested in an EVE-NG lab.

Đồ án tốt nghiệp đại học, Học viện Công nghệ Bưu chính Viễn thông (PTIT), 2026.
Đề tài: *Xây dựng hệ thống giám sát an ninh mạng để phát hiện và tự động giảm thiểu tấn công DDoS dựa trên NetFlow và Prometheus cho mạng doanh nghiệp.*

## Hệ thống làm được gì

- Thu thập NetFlow từ cặp router Cisco chạy HSRP, qua hai kênh song song (XFlow Exporter và GoFlow2).
- Phát hiện **SYN Flood, HTTP Flood, UDP Flood** và số kết nối TCP bất thường (kiểu Slowloris) bằng luật PromQL với đường cơ sở động (trung vị trượt 10 phút), hai mức Warning và Critical.
- Khi có cảnh báo Critical, **SOAR Engine** (Python, Flask, Netmiko) tự đăng nhập SSH bằng khóa RSA vào cả hai router **song song**, áp ACL, TCP Intercept hoặc rate-limit phù hợp từng loại tấn công.
- Gửi thông báo qua Telegram, hiển thị dashboard 22 panel trên Grafana, và **tự hoàn nguyên** cấu hình khi lưu lượng trở lại bình thường.
- Có danh sách trắng, giới hạn 15 IP trong ACL, hàng đợi ưu tiên (Critical trước Warning), chống trùng cảnh báo.

## Kiến trúc

![Luồng hoạt động của hệ thống](docs/images/workflow.jpg)

1. Máy tấn công (VLAN 30) gửi lưu lượng tới máy chủ web (VLAN 20).
2. Cặp router R1 (Active) và R2 (Standby) chạy HSRP, xuất NetFlow tới máy Ubuntu giám sát.
3. Prometheus thu thập số liệu từ GoFlow2 (qua exporter tự viết), XFlow Exporter và node_exporter của máy chủ web, rồi đánh giá luật cảnh báo mỗi 5 giây.
4. Alertmanager gom nhóm, ức chế Warning khi đã có Critical cùng loại, rồi gọi webhook tới SOAR Engine.
5. SOAR Engine đẩy cấu hình giảm thiểu xuống R1 và R2, báo qua Telegram và theo dõi để hoàn nguyên.

### Mô hình mạng (EVE-NG)

![Sơ đồ mạng](docs/images/topology.jpg)

| Vùng | Dải địa chỉ | Thiết bị |
|---|---|---|
| VLAN 10 – USER | 10.0.10.0/24 | PC-NORMAL (10.0.10.20) |
| VLAN 20 – SERVER | 10.0.20.0/24 | WebServer (10.0.20.10) |
| VLAN 30 – ATTACKER | 10.0.30.0/24 | PC-ATTACK1/2/3 (10.0.30.10/20/30) |
| WAN / giám sát | 192.168.244.0/24 | R1 .10, R2 .11, Ubuntu giám sát .129, gateway .2 |

Router-on-a-stick trên trunk 802.1Q, HSRP (R1 priority 150, R2 mặc định 100, preempt), NAT overload ra Internet, NAT tĩnh cổng 9100 cho node_exporter, ACL và CoPP để bảo vệ control plane.

## Công nghệ

| Lớp | Công cụ |
|---|---|
| Mạng | Cisco IOSv trên EVE-NG, HSRP, VLAN/trunk 802.1Q, NAT/PAT, ACL, CoPP, Flexible NetFlow |
| Thu thập và lưu trữ | XFlow Exporter, GoFlow2, exporter Python tự viết, Prometheus |
| Cảnh báo và hiển thị | Alertmanager, Grafana, Telegram Bot |
| Tự động hóa | Python (Flask, Netmiko), SSH khóa RSA |
| Triển khai | Docker, Ubuntu 22.04 (Netplan) |

## Luật phát hiện và biện pháp giảm thiểu

Hai mức cảnh báo loại trừ nhau, tính theo tỷ lệ giữa tốc độ gói hiện tại và đường cơ sở (trung vị 10 phút gần nhất, sàn 50 pps):

- **Warning**: từ 150% đến 250% đường cơ sở, chỉ gửi thông báo.
- **Critical**: trên 250% đường cơ sở, kích hoạt SOAR.
- SYN Flood và HTTP Flood được phân biệt theo kích thước gói trung bình (nhỏ hơn hoặc lớn hơn 150 byte).

| Loại tấn công | Hành động SOAR đẩy xuống R1 và R2 |
|---|---|
| SYN Flood | ACL cho phép TCP tới web server, bật `ip tcp intercept`, uRPF chặt, ACL chặn tối đa 15 IP nguồn |
| UDP Flood | `rate-limit input` 2 Mbps trên Gi0/0.30 (cổng con VLAN attacker) |
| HTTP Flood | `rate-limit input` 5 Mbps trên Gi0/0.30 |
| Số kết nối TCP cao | Như HTTP Flood |

Chi tiết xem [docs/detection-and-response.md](docs/detection-and-response.md).

## Kết quả thực nghiệm

Đo trên 15 lượt (3 loại tấn công, mỗi loại 5 lượt, nhiều IP nguồn):

| Kịch bản | Phát hiện (trung vị) | Thực thi cấu hình trên R2 (trung vị) | Tổng thời gian ứng phó trên R2 (trung vị) |
|---|---|---|---|
| SYN Flood | 54 s | 10,3 s | 65 s |
| HTTP Flood | 45 s | 5,5 s | 50 s |
| UDP Flood | 44 s | 4,2 s | 49 s |

- Nhận diện và chặn đúng **15/15 IP nguồn** ở mỗi kịch bản.
- **0% cảnh báo giả** trong 30 phút lưu lượng nền sạch.
- Sau khi biện pháp có hiệu lực, ping từ PC-NORMAL (người dùng hợp lệ) trở về **2,26–3,94 ms, mất gói 0%**.
- R1 (router Active) bị bão hòa CPU khi bị tấn công nên lần thử SSH đầu thất bại, được cấu hình thành công ở lần thử nền sau khoảng 92–146 s. Đây là lý do SOAR cấu hình R1 và R2 song song và ưu tiên R2.

![Dashboard Grafana](docs/images/grafana-dashboard.jpg)

![Phát hiện SYN Flood trên dashboard](docs/images/syn-flood-detection.jpg)

![Luật cảnh báo trên Prometheus](docs/images/prometheus-alert-rules.jpg)

## Cấu trúc thư mục

```
.
├── network/                     # Cấu hình thiết bị mạng của lab
│   ├── r1-active.cfg            #   R1: HSRP active, NAT, NetFlow, SSH khóa công khai, CoPP
│   ├── r2-standby.cfg           #   R2: HSRP standby
│   ├── switch.cfg               #   Switch: VLAN 10/20/30, trunk, access port
│   ├── netplan-example.yaml     #   IP tĩnh cho PC Ubuntu
│   └── ssh_config.example       #   SSH config để SOAR đăng nhập router
├── monitoring/
│   ├── start-stack.sh           # Khởi chạy XFlow, GoFlow2, Prometheus, Alertmanager, Grafana
│   ├── prometheus/              # prometheus.yml, alert-rules.yml
│   ├── alertmanager/            # alertmanager.yml (webhook tới SOAR, inhibit_rules)
│   └── goflow-exporter/         # Exporter Python: log JSON của GoFlow2 thành metric Prometheus
├── soar/
│   └── soar_goflow.py           # SOAR Engine
├── docs/                        # Hướng dẫn dựng lab, mô tả luật phát hiện, hình ảnh
├── .env.example                 # Biến môi trường cần đặt (không commit .env)
└── requirements.txt
```

## Chạy lại mô hình

Hướng dẫn đầy đủ nằm ở [docs/lab-setup.md](docs/lab-setup.md). Tóm tắt:

```bash
# 1. Dựng mạng trên EVE-NG theo sơ đồ, nạp network/*.cfg lên R1, R2, Switch
#    (thay <MAT_KHAU> trong file cfg bằng mật khẩu của bạn)

# 2. Trên máy Ubuntu giám sát
git clone https://github.com/lhk1702/ddos-detection-soar-netflow.git
cd ddos-detection-soar-netflow
bash monitoring/start-stack.sh

# 3. Cài thư viện Python và đặt biến môi trường
pip install -r requirements.txt
cp .env.example .env     # điền TELEGRAM_TOKEN, TELEGRAM_CHAT_ID rồi: set -a; source .env; set +a

# 4. Chạy exporter và SOAR (mỗi lệnh một terminal)
python3 monitoring/goflow-exporter/goflow_exporter.py
python3 soar/soar_goflow.py
```

Grafana tại `http://<ip-ubuntu>:3000`, Prometheus tại `:9090`, Alertmanager tại `:9093`.

## Phạm vi và lưu ý an toàn

- Toàn bộ thử nghiệm thực hiện trong môi trường lab **cô lập** trên EVE-NG. Repo này **không chứa** mã hay lệnh tạo lưu lượng tấn công; các kịch bản kiểm thử dùng công cụ phổ biến như hping3 và ApacheBench trong mạng lab.
- Cấu hình router, địa chỉ IP và ngưỡng trong repo là của mô hình lab, cần điều chỉnh trước khi dùng ở môi trường khác.
- Token Telegram, mật khẩu và khóa SSH **không** nằm trong repo. Dùng biến môi trường như trong `.env.example`.

## Nhóm thực hiện

Nhóm 119, lớp D22VT, Khoa Viễn thông 1, PTIT:

- Nguyễn Thành Duy
- Đinh Tiến Đạt
- Lương Hải Khoa

Giảng viên hướng dẫn: ThS. Lê Tùng Hoa.

## Giấy phép

[MIT](LICENSE)
