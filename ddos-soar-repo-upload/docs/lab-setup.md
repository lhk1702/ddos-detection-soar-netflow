# Dựng lại mô hình lab

## 1. Yêu cầu

| Thành phần | Ghi chú |
|---|---|
| EVE-NG | Image Cisco IOSv (2 router), một switch Cisco L2 của EVE-NG, 5 PC Ubuntu 22.04 (1 web server, 1 PC người dùng, 3 PC tấn công) |
| Máy Ubuntu giám sát | Ubuntu 22.04, Docker, Python 3, nối cùng mạng với cổng WAN của hai router (mô hình dùng 192.168.244.129/24) |
| Phiên bản | Prometheus 2.42 trở lên (cần `keep_firing_for`) |

Sơ đồ và bảng địa chỉ xem ở [README](../README.md#mô-hình-mạng-eve-ng).

## 2. Cấu hình thiết bị mạng

Nạp theo thứ tự:

1. `network/switch.cfg`: VLAN 10/20/30, hai trunk tới R1 và R2, các cổng access.
2. `network/r1-active.cfg` và `network/r2-standby.cfg`: sub-interface, HSRP, NAT, NetFlow đa kênh, SSH, CoPP.
3. Trong hai file `.cfg`, thay `<MAT_KHAU>` bằng mật khẩu của bạn cho tài khoản `admin` và `soar-bot`.
4. IP tĩnh cho PC Ubuntu: xem `network/netplan-example.yaml` (đổi địa chỉ cho từng máy), áp dụng bằng `sudo netplan apply`.

Kiểm tra: `show standby brief` (R1 Active, R2 Standby), `show flow exporter`, `show flow monitor XFLOW-MONITOR cache`.

## 3. SSH bằng khóa công khai cho SOAR

SOAR đăng nhập router bằng khóa RSA, không dùng mật khẩu.

```bash
# Trên máy Ubuntu giám sát
ssh-keygen -t rsa -b 2048 -f ~/.ssh/soar_key
cat ~/.ssh/soar_key.pub | awk '{print $2}' | fold -b -w 72    # chuỗi khóa "sạch", chia dòng 72 ký tự
```

Trên **từng router**, dán chuỗi khóa sạch vào `key-string`:

```
configure terminal
ip ssh pubkey-chain
 username soar-bot
  key-string
   <dán từng dòng của chuỗi khóa>
  exit
 exit
exit
```

Router tự đổi chuỗi thành `key-hash` ngắn (kiểm tra bằng `show running-config | begin ip ssh pubkey-chain`). Dòng `key-hash` trong `network/*.cfg` là của khóa gốc của đồ án, cần thay bằng khóa của bạn.

Lỗi thường gặp:

| Lỗi | Nguyên nhân và cách xử lý |
|---|---|
| `%SSH: Failed to decode the key value` | Dán nguyên dòng `ssh-rsa AAAA... user@host`. Router chỉ nhận phần giữa, không có tiền tố `ssh-rsa` và không có phần đuôi `user@host`. Xóa bằng `no ip ssh pubkey-chain` rồi dán lại. |
| Khóa quá dài, dán một lần bị lỗi | Chia thành nhiều dòng khoảng 72 ký tự bằng `fold -b -w 72`, dán từng dòng. |
| SOAR không SSH được vào một router | Thiếu khối `Host` của router đó trong `~/.ssh/config`. Dùng `network/ssh_config.example` (có sẵn cho R1 .10 và R2 .11), kiểm tra bằng `ssh -i ~/.ssh/soar_key soar-bot@192.168.244.11`. |

`network/ssh_config.example` bật các thuật toán cũ (`diffie-hellman-group14-sha1`, `ssh-rsa`) để SSH client trên Ubuntu kết nối được với IOSv trong lab. Không nên dùng ngoài môi trường lab.

## 4. Ngăn xếp giám sát

```bash
bash monitoring/start-stack.sh
```

Script chép cấu hình vào `~/prometheus/config`, `~/alertmanager/config`, rồi chạy 5 container: `xflow-exporter`, `goflow2`, `prometheus`, `alertmanager`, `grafana`. Prometheus và Alertmanager gọi nhau qua địa chỉ cầu nối Docker `172.17.0.1`.

Trên **máy chủ web** (10.0.20.10) cài node_exporter, lắng nghe cổng 9100. Prometheus lấy số liệu qua `192.168.244.10:9100` (NAT tĩnh trên R1).

Exporter cho GoFlow2 và SOAR chạy trên máy host, mỗi tiến trình một terminal:

```bash
pip install -r requirements.txt
python3 monitoring/goflow-exporter/goflow_exporter.py     # metric tại :8000
set -a; source .env; set +a
python3 soar/soar_goflow.py                               # webhook tại :5000, metric tại :5000/metrics
```

Exporter đọc log container `goflow2` bằng `docker logs -f`, nên tài khoản chạy cần quyền dùng Docker.

## 5. Grafana

Mở `http://<ip-ubuntu>:3000`, thêm data source Prometheus với URL `http://172.17.0.1:9090`. Dashboard của đồ án gồm 22 panel, chia nhóm: tổng quan máy chủ đích (gói/giây, % so với đường cơ sở TCP:80 và UDP, băng thông, số IP nguồn, số cảnh báo đang kích hoạt), lưu lượng theo giao thức và cổng đích, top 10 IP nguồn, và các panel của SOAR Engine. Dùng các metric `goflow_*`, `xflow_*`, `webserver:baseline_*`, `node_netstat_Tcp_CurrEstab` và metric của SOAR. Ảnh minh họa ở [README](../README.md#kết-quả-thực-nghiệm).

## 6. Kiểm tra hệ thống đã sẵn sàng

- Prometheus `http://<ip>:9090/targets`: các job `xflow`, `webserver-node`, `goflow-custom-exporter`, `soar-engine` ở trạng thái UP.
- Prometheus `http://<ip>:9090/alerts`: nhóm `ddos-detection-rules` có 8 luật, ban đầu đều Inactive.
- Nếu chưa đặt `TELEGRAM_TOKEN` và `TELEGRAM_CHAT_ID`, SOAR vẫn chạy nhưng chỉ ghi cảnh báo vào log và bỏ qua tin nhắn Telegram.

Phần kiểm thử tấn công không có trong repo này; chỉ thực hiện trong mạng lab cô lập của bạn.
