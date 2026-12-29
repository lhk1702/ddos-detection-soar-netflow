# Phát hiện và ứng phó

Tài liệu này mô tả cách các thành phần phối hợp. Mã nguồn tương ứng: `monitoring/prometheus/alert-rules.yml`, `monitoring/alertmanager/alertmanager.yml`, `soar/soar_goflow.py`.

## 1. Dữ liệu đầu vào

Hai kênh NetFlow song song từ R1 và R2 (Flexible NetFlow, `cache timeout active 10`):

| Kênh | Bộ thu | Cổng | Dùng để |
|---|---|---|---|
| 1 | GoFlow2 (NetFlow v9, xuất JSON) | UDP 2055 | Exporter Python đọc log và tạo metric `goflow_bytes_total`, `goflow_packets_total` theo `src_ip`, `dst_ip`, `proto`, `dst_port` |
| 2 | XFlow Exporter | UDP 4739, metric HTTP 10053 | Metric dùng cho Grafana |

Ngoài ra Prometheus lấy `node_netstat_Tcp_CurrEstab` từ node_exporter trên máy chủ web (cổng 9100, đi qua NAT tĩnh trên R1) và metric tự đo của SOAR Engine (cổng 5000).

Chu kỳ thu thập 15 giây; luật cảnh báo được đánh giá mỗi 5 giây.

## 2. Luật phát hiện

**Đường cơ sở động.** Hai recording rule `webserver:baseline_tcp80_pps` và `webserver:baseline_udp_pps` là trung vị của tốc độ gói trong 10 phút gần nhất, lùi 1 phút (`offset 1m`) để không tính chính phút hiện tại, có sàn 50 pps. Dùng trung vị thay vì trung bình để cuộc tấn công đang diễn ra không kéo đường cơ sở lên theo.

**Hai mức, loại trừ nhau** (ρ là tỷ lệ tốc độ gói hiện tại trên đường cơ sở):

| Mức | Điều kiện | Hành động |
|---|---|---|
| Warning | 150% < ρ ≤ 250% | Chỉ thông báo (`alert_only`) |
| Critical | ρ > 250% | Kích hoạt SOAR |

**Bốn nhóm luật:**

| Luật | Điều kiện đặc trưng |
|---|---|
| SYN Flood | TCP cổng 80, kích thước gói trung bình < 150 B |
| HTTP Flood | TCP cổng 80, kích thước gói trung bình ≥ 150 B |
| UDP Flood | Lưu lượng UDP tới máy chủ, kèm sàn tuyệt đối > 100 pps để tránh báo giả khi đường cơ sở quá thấp |
| High TCP Connections | `node_netstat_Tcp_CurrEstab` > 50 (Warning) hoặc > 150 (Critical) |

Các luật Critical có `keep_firing_for: 1m` để khi tấn công giảm dần không sinh thêm tin Warning thừa. Alertmanager có `inhibit_rules` (Critical ức chế Warning cùng `attack_type`).

## 3. SOAR Engine

Luồng xử lý một cảnh báo:

1. **Tiếp nhận.** `/webhook` bỏ cảnh báo `resolved`, chống trùng (10 s cho Critical, 60 s cho Warning), đưa vào hàng đợi ưu tiên: Critical xử lý trước Warning.
2. **Làm giàu.** Truy vấn Prometheus lấy tốc độ gói, băng thông, tỷ lệ so với đường cơ sở để đưa vào tin nhắn.
3. **Chọn mục tiêu.** Lấy tối đa 20 IP nguồn có tốc độ gói > 0 tới máy chủ web, loại IP không hợp lệ và IP trong danh sách trắng. Chỉ biện pháp `tcp_intercept` dùng danh sách này (tối đa 15 IP trong ACL).
4. **Đẩy cấu hình.** Hai luồng `router_worker` cấu hình R1 và R2 **song song** qua SSH khóa RSA. Lượt đầu dùng hồ sơ timeout ngắn; router chưa vào được sẽ được thử lại ở nền với hồ sơ kiên nhẫn hơn. Tiến trình `pool_loop` giữ sẵn phiên SSH tới cả hai router, làm mới mỗi 45 giây.
5. **Thông báo.** Tin nhắn đi qua hàng đợi Telegram riêng, nên Telegram chậm không chặn luồng xử lý cảnh báo.
6. **Hoàn nguyên.** `auto_recovery` theo dõi tốc độ gói so với đường cơ sở; khi an toàn trở lại thì gỡ cấu hình giảm thiểu và báo kết quả.

Các biện pháp theo loại tấn công:

| Loại | Cấu hình đẩy xuống router |
|---|---|
| SYN Flood (`tcp_intercept`) | ACL 100 cho phép TCP tới web server cổng 80, `ip tcp intercept`, uRPF chặt, ACL `BLOCK-ATTACKER` (tối đa 15 IP) chiều vào trên Gi0/0.30 |
| UDP Flood (`rate_limit_udp`) | `rate-limit input` 2 Mbps trên Gi0/0.30 |
| HTTP Flood, High TCP Connections (`rate_limit_http`) | `rate-limit input` 5 Mbps trên Gi0/0.30 |

Lưu ý: lệnh `rate-limit` ở đây áp dụng cho toàn bộ lưu lượng vào Gi0/0.30 (chưa lọc riêng từng cổng dịch vụ) vì lưu lượng tấn công thường đến từ nhiều nguồn hoặc nguồn giả mạo. Đây là điểm cần cải tiến nếu đưa vào môi trường thật.

## 4. Giới hạn đã biết

- Thử nghiệm thực hiện trên mô hình lab với router ảo (IOSv), chưa kiểm chứng trên thiết bị thật hay lưu lượng thật.
- Thời gian phát hiện (khoảng 44–54 s theo trung vị) chịu ảnh hưởng của cửa sổ `rate[1m]`, chu kỳ thu thập 15 s, `for: 5s` và `group_wait: 5s`.
- Khi bị tấn công, CPU của R1 (Active) bão hòa nên cấu hình trên R1 chỉ thành công sau khoảng 92–146 s; R2 là router được cấu hình nhanh (4,2–10,3 s theo trung vị).
