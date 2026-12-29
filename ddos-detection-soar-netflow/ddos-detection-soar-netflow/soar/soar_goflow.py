"""SOAR Engine: nhận webhook từ Alertmanager, truy vấn Prometheus và đẩy cấu hình giảm thiểu DDoS xuống router Cisco qua SSH (Netmiko).

Cấu hình bí mật đọc từ biến môi trường (xem .env.example):
  TELEGRAM_TOKEN, TELEGRAM_CHAT_ID, SOAR_SSH_KEY, ROUTER_ENABLE_SECRET
"""
from flask import Flask, request, Response
from netmiko import ConnectHandler
import logging, threading, time, queue, requests, os
from datetime import datetime
import html
import ipaddress
from collections import defaultdict
from prometheus_client import Gauge, Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
app = Flask(__name__)
# ================= CẤU HÌNH LOGGING =================
logging.basicConfig(filename='/tmp/soar_engine.log', level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logging.getLogger("paramiko").setLevel(logging.WARNING)
logging.getLogger("werkzeug").setLevel(logging.ERROR)
console = logging.StreamHandler()
console.setLevel(logging.INFO)
formatter = logging.Formatter('[%(asctime)s] %(message)s', datefmt='%H:%M:%S')
console.setFormatter(formatter)
logging.getLogger('').addHandler(console)
# ================= CẤU HÌNH HỆ THỐNG =================
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
SSH_KEY_FILE = os.path.expanduser(os.environ.get("SOAR_SSH_KEY", "~/.ssh/soar_key"))
ENABLE_SECRET = os.environ.get("ROUTER_ENABLE_SECRET", "")
PROMETHEUS_URL = "http://localhost:9090/api/v1/query"
WHITELIST_IPS = [
    "192.168.244.129", "192.168.244.10", "192.168.244.11", "10.0.20.10", "127.0.0.1"
]
ROUTERS = [
    {
        'host': '192.168.244.10', 'device_type': 'cisco_ios', 'username': 'soar-bot', 
        'use_keys': True, 'key_file': SSH_KEY_FILE, 'secret': ENABLE_SECRET, 
        'ssh_config_file': '~/.ssh/config', 'allow_auto_change': False, 
        'global_delay_factor': 3, 'fast_cli': False, 'conn_timeout': 60, 
        'banner_timeout': 60, 'read_timeout_override': 60, 
        'disabled_algorithms': {'pubkeys': ['rsa-sha2-256', 'rsa-sha2-512']}
    },
    {
        'host': '192.168.244.11', 'device_type': 'cisco_ios', 'username': 'soar-bot', 
        'use_keys': True, 'key_file': SSH_KEY_FILE, 'secret': ENABLE_SECRET, 
        'ssh_config_file': '~/.ssh/config', 'allow_auto_change': False, 
        'global_delay_factor': 3, 'fast_cli': False, 'conn_timeout': 60, 
        'banner_timeout': 60, 'read_timeout_override': 60, 
        'disabled_algorithms': {'pubkeys': ['rsa-sha2-256', 'rsa-sha2-512']}
    }
]
ROUTER_NAMES = {'192.168.244.10': 'R1-ACTIVE', '192.168.244.11': 'R2-STANDBY'}
alert_queue = queue.PriorityQueue()
ALERT_CACHE = {}
RECOVERY_LOCKS = defaultdict(threading.Lock)
ACTIVE_INCIDENTS = {}
STATE_LOCK = threading.RLock()
BASELINE_TCP_QUERY = 'webserver:baseline_tcp80_pps'
BASELINE_UDP_QUERY = 'webserver:baseline_udp_pps'
# ---- SSH: chiến lược "thử nhanh, chuyển router ngay, thử lại ở nền" ----
# Lỗi thực tế khi bị flood: R1 (HSRP active) bão hòa CPU nên phiên SSH treo ở bước đọc banner,
# mỗi lần thử chờ cả 60 s (conn_timeout) + 60 s (banner_timeout); 3 lần thử nối tiếp mất hơn
# 4 phút trong khi R2 chưa hề được đụng tới. Cách mới:
#   1) R1 và R2 được cấu hình SONG SONG, mỗi router có luồng riêng, nên R1 treo không làm R2 chậm.
#   2) Lần thử đầu dùng profile NHANH (timeout ngắn): không vào được thì bỏ ngay, không chờ.
#   3) Router chưa vào được vẫn được thử lại ở NỀN (profile KIÊN NHẪN hơn) cho tới khi thành công
#      hoặc hết số lần; Telegram báo "Router đang thử lại" thay vì chặn cả hàng đợi.
QUICK_SSH   = {'conn_timeout': 10, 'banner_timeout': 15, 'auth_timeout': 15,
               'global_delay_factor': 2, 'read_timeout_override': 45}
PATIENT_SSH = {'conn_timeout': 30, 'banner_timeout': 45, 'auth_timeout': 30,
               'global_delay_factor': 3, 'read_timeout_override': 60}
ROUTER_MAX_ATTEMPTS = 4       # 1 lần nhanh + 3 lần kiên nhẫn ở NỀN (không chặn việc xử lý cảnh báo). Thử dồn dập chỉ làm
                              # router đang quá tải càng nghẽn thêm, nên ít lần nhưng cách xa nhau.
ROUTER_RETRY_DELAY = 5        # giây chờ trước lần thử lại đầu; các lần sau gấp đôi (5, 10, 20), tối đa ROUTER_RETRY_MAX_DELAY
ROUTER_RETRY_MAX_DELAY = 30
FIRST_PASS_MAX_WAIT = 30      # tối đa chờ kết quả lần thử đầu của cả hai router trước khi báo Telegram
FIRST_PASS_GRACE = 5          # đã có 1 router xong thì chỉ chờ thêm tối đa ngần này giây cho router còn lại
ROUTER_LOCKS = defaultdict(threading.Lock)   # mỗi lúc chỉ 1 phiên SSH tới 1 router (tránh cạn vty)
# ---- Phiên SSH dựng sẵn ----
# Khi bị flood, bước bắt tay SSH (banner/auth) là chỗ treo. Giữ sẵn 1 phiên tới mỗi router từ lúc
# bình thường; khi có tấn công thì dùng lại phiên đó, không phải bắt tay nữa. Phiên chết thì tự mở lại.
SSH_POOL_ENABLED = True
POOL_CHECK_S = 45             # chu kỳ kiểm tra/giữ phiên (cũng giữ cho exec-timeout của vty không ngắt phiên)
SSH_POOL = {}                 # host -> phiên đang mở sẵn
# ---- Chuyển HSRP sang R2 khi R1 không vào được ----
# Cấu hình chặn trên R2 chỉ có tác dụng nếu R2 NHẬN lưu lượng. R1 đang là HSRP Active (ưu tiên 150,
# preempt) nên nếu R1 treo thì R2 vẫn không thấy lưu lượng tấn công. Bật mục này để SOAR nâng ưu tiên
# HSRP của R2 lên trên R1 (kèm preempt), và trả về mức cũ khi gỡ biện pháp.
# MẶC ĐỊNH TẮT vì phụ thuộc cấu hình của bạn: sửa HSRP_GROUPS cho đúng (xem `show standby brief`) rồi đặt True.
HSRP_FAILOVER = False
HSRP_ACTIVE_ROUTER = '192.168.244.10'     # R1: router đang là Active
HSRP_BACKUP_ROUTER = '192.168.244.11'     # R2: router được nâng lên Active khi cần
HSRP_GROUPS = [                           # (interface, nhóm HSRP, ưu tiên khi ép Active, ưu tiên bình thường của R2)
    ("GigabitEthernet0/0.20", 20, 200, 100),
    ("GigabitEthernet0/0.30", 30, 200, 100),
]
# ---- Khôi phục (thông số theo file SOAR của bạn: đo mỗi 15 s, 3 lần an toàn liên tiếp, θ = 120% baseline) ----
# Muốn nhạy hơn: RECOVERY_POLL_S = 10, RECOVERY_SAFE_CHECKS = 4, RECOVERY_RATE_WINDOW = "30s" (bản sửa trước đó của bạn).
RECOVERY_POLL_S = 15          # đo mỗi 15 s (= chu kỳ scrape)
RECOVERY_SAFE_CHECKS = 3      # 3 lần an toàn liên tiếp (= 45 s) mới gỡ
RECOVERY_RATE_WINDOW = "1m"   # cửa sổ rate() dùng cho việc quyết định giữ/gỡ
RECOVERY_PCT = 120            # θ = 120% đường cơ sở
RECOVERY_CONN_SAFE = 50       # ngưỡng số kết nối (High TCP Connections)
RECOVERY_STATUS_EVERY_S = 300 # tấn công còn tiếp diễn: nhắc Telegram mỗi 5 phút (vòng đo không giới hạn số lần)
# ================= METRICS CHO GRAFANA =================
# Chỉ để QUAN SÁT: không ảnh hưởng logic phát hiện/ứng phó. Prometheus scrape tại /metrics
# (job soar-engine, 172.17.0.1:5000). Dữ liệu về chính SOAR: đang làm gì, có chặn được không.
METRIC_MITIGATION_ACTIVE = Gauge("soar_mitigation_active", "1 nếu đang có biện pháp chặn/rate-limit cho loại tấn công này", ["attack_type", "action"])
METRIC_BLOCKED_IPS = Gauge("soar_blocked_ips", "Số IP nguồn đang bị chặn trong ACL BLOCK-ATTACKER", ["attack_type"])
METRIC_BLOCKED_IP_ACTIVE = Gauge("soar_blocked_ip_active", "1 nếu IP nguồn này đang bị chặn trong ACL BLOCK-ATTACKER", ["ip", "attack_type"])
METRIC_ROUTER_REACHABLE = Gauge("soar_router_reachable", "1 nếu SSH tới router thành công ở lần gọi gần nhất, 0 nếu mất kết nối", ["router"])
METRIC_ACTIONS_APPLIED = Counter("soar_actions_applied_total", "Số lần SOAR đã áp dụng thành công 1 biện pháp", ["attack_type", "action"])
METRIC_MITIGATIONS_REMOVED = Counter("soar_mitigations_removed_total", "Số lần SOAR đã gỡ biện pháp sau khi lưu lượng ổn định", ["attack_type"])
METRIC_ALERTS_RECEIVED = Counter("soar_webhook_alerts_total", "Số alert Alertmanager đã đẩy vào hàng đợi xử lý", ["attack_type", "severity"])
METRIC_ACTION_LATENCY = Histogram("soar_action_latency_seconds", "Thời gian từ lúc lấy alert ra khỏi hàng đợi đến lúc đẩy xong cấu hình lên router",
                                  ["attack_type", "action"], buckets=(.1, .25, .5, 1, 2, 5, 10, 20, 30, 60))
BLOCKED_BY_INCIDENT = {}   # incident_key -> tập IP đã chặn (để dọn metric khi gỡ)
def metrics_mark_applied(incident_key, atk_type, action, blocked_ips, elapsed_s):
    METRIC_MITIGATION_ACTIVE.labels(attack_type=atk_type, action=action).set(1)
    METRIC_ACTIONS_APPLIED.labels(attack_type=atk_type, action=action).inc()
    METRIC_ACTION_LATENCY.labels(attack_type=atk_type, action=action).observe(elapsed_s)
    with STATE_LOCK:
        BLOCKED_BY_INCIDENT[incident_key] = BLOCKED_BY_INCIDENT.get(incident_key, set()) | set(blocked_ips)
        now_blocked = set(BLOCKED_BY_INCIDENT[incident_key])
    if now_blocked:
        METRIC_BLOCKED_IPS.labels(attack_type=atk_type).set(len(now_blocked))
        for ip in now_blocked:
            METRIC_BLOCKED_IP_ACTIVE.labels(ip=ip, attack_type=atk_type).set(1)
def metrics_mark_removed(incident_key, atk_type):
    action = incident_key.split(":", 1)[1] if ":" in incident_key else ""
    METRIC_MITIGATION_ACTIVE.labels(attack_type=atk_type, action=action).set(0)
    METRIC_BLOCKED_IPS.labels(attack_type=atk_type).set(0)
    with STATE_LOCK:
        gone = BLOCKED_BY_INCIDENT.pop(incident_key, set())
    for ip in gone:   # .remove() để không phình cardinality khi test nhiều IP giả mạo
        try: METRIC_BLOCKED_IP_ACTIVE.remove(ip, atk_type)
        except KeyError: pass
    METRIC_MITIGATIONS_REMOVED.labels(attack_type=atk_type).inc()
# ================= HÀM HỖ TRỢ =================
# ================= GỬI TELEGRAM BẤT ĐỒNG BỘ =================
# Tin nhắn đi qua hàng đợi riêng và một luồng gửi riêng: Telegram chậm không còn giữ luồng xử lý
# cảnh báo (trước đây mỗi tin chặn luồng chính tới 20 s), mà thứ tự tin vẫn được giữ nguyên.
tg_queue = queue.Queue()
def _send_tg(msg):
    if not TELEGRAM_TOKEN or not CHAT_ID:
        logging.warning("[TELEGRAM] chưa cấu hình TELEGRAM_TOKEN/TELEGRAM_CHAT_ID, bỏ qua tin nhắn")
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    for attempt in range(3):
        try:
            res = requests.post(url, json={"chat_id": CHAT_ID, "text": msg, "parse_mode": "HTML"}, timeout=20)
            try: result = res.json()
            except ValueError: result = {}
            if res.status_code == 200 and result.get("ok") is True:
                logging.info("📨 [TELEGRAM] đã gửi")
                return True
            logging.error("❌ [TELEGRAM] Lần %s thất bại: HTTP %s", attempt + 1, res.status_code)
        except Exception as exc:
            logging.error("❌ [TELEGRAM] Lần %s lỗi: %s", attempt + 1, exc)
        time.sleep(2)
    return False
def _tg_worker():
    while True:
        msg = tg_queue.get()
        try: _send_tg(msg)
        except Exception as exc: logging.error("❌ [TELEGRAM] Lỗi không mong đợi: %s", exc)
        finally: tg_queue.task_done()
threading.Thread(target=_tg_worker, daemon=True).start()
def notify_tg(msg):
    tg_queue.put(msg)
    return True
def query_prometheus(query):
    try:
        response = requests.get(PROMETHEUS_URL, params={"query": query}, timeout=8)
        response.raise_for_status()
        data = response.json()
        if data.get("status") != "success": return None
        results = data.get("data", {}).get("result", [])
        if not results: return None
        return float(results[0]["value"][1])
    except Exception:
        return None
def get_top_attacker_ips(atk_type):
    """
    Lấy danh sách IP nguồn đang thực sự gửi lưu lượng
    đến Web Server 10.0.20.10.
    Chỉ lấy các IP có PPS > 0 để tránh giữ lại IP cũ
    khi lưu lượng tấn công đã dừng.
    """
    atk_upper = (atk_type or "").upper()
    base = 'dst_ip="10.0.20.10"'
    # Xác định loại lưu lượng cần truy vấn
    if "UDP" in atk_upper:
        traffic_filter = f'{base}, proto="UDP"'
    elif any(key in atk_upper for key in ("SYN", "HTTP")):
        traffic_filter = (
            f'{base}, proto="TCP", dst_port="80"'
        )
    else:
        # Fallback cho High TCP Connections hoặc loại khác
        traffic_filter = base
    # Chỉ lấy IP có tốc độ gửi gói tin lớn hơn 0
    query = f'''
        topk(
            20,
            (
                sum by (src_ip) (
                    rate(
                        goflow_packets_total{{{traffic_filter}}}[1m]
                    )
                ) > 0
            )
        )
    '''
    try:
        response = requests.get(
            PROMETHEUS_URL,
            params={"query": query},
            timeout=8
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("status") != "success":
            logging.error(
                "[PROMETHEUS] Truy vấn Top Attacker IP thất bại"
            )
            return []
        results = payload.get("data", {}).get("result", [])
        found = []
        for item in results:
            metric = item.get("metric", {})
            raw_ip = metric.get("src_ip")
            if not raw_ip:
                continue
            # Kiểm tra địa chỉ IP hợp lệ
            try:
                ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                logging.warning(
                    "[SOAR] Bỏ qua địa chỉ IP không hợp lệ: %s",
                    raw_ip
                )
                continue
            # Loại bỏ IP nằm trong danh sách Whitelist
            if ip in WHITELIST_IPS:
                continue
            # Không thêm IP trùng lặp
            if ip not in found:
                found.append(ip)
                # Lấy PPS để ghi log
                try:
                    pps = float(item.get("value", [None, 0])[1])
                except (ValueError, TypeError, IndexError):
                    pps = 0
                logging.info(
                    "[SOAR] Phát hiện IP nguồn: %s | PPS: %.2f",
                    ip,
                    pps
                )
        logging.info(
            "[SOAR] Tổng số IP nguồn đang hoạt động: %s",
            len(found)
        )
        return found[:20]
    except requests.exceptions.Timeout:
        logging.error(
            "[PROMETHEUS] Timeout khi truy vấn Top Attacker IP"
        )
        return []
    except requests.exceptions.RequestException as exc:
        logging.error(
            "[PROMETHEUS] Lỗi kết nối: %s",
            exc
        )
        return []
    except Exception as exc:
        logging.exception(
            "[SOAR] Lỗi khi lấy danh sách IP tấn công: %s",
            exc
        )
        return []
def get_metrics_for_attack(atk_type, window="1m"):
    upper = (atk_type or "").upper()
    if "UDP" in upper:
        return (f'sum(rate(goflow_packets_total{{dst_ip="10.0.20.10", proto="UDP"}}[{window}]))', BASELINE_UDP_QUERY, False)
    if "HIGH TCP CONNECTIONS" in upper or "SLOWLORIS" in upper:
        return ('node_netstat_Tcp_CurrEstab', None, True)
    return (f'sum(rate(goflow_packets_total{{dst_ip="10.0.20.10", proto="TCP", dst_port="80"}}[{window}]))', BASELINE_TCP_QUERY, False)

def recovery_limit(atk_type, baseline):
    upper = (atk_type or "").upper()
    if "HIGH TCP CONNECTIONS" in upper or "SLOWLORIS" in upper: return RECOVERY_CONN_SAFE, "kết nối"
    return (baseline * RECOVERY_PCT / 100 if baseline else None), "pps"
def cleanup_commands(incident):
    commands = []
    if incident.get("acl_applied"): commands += ["interface Gi0/0.30", "no ip access-group BLOCK-ATTACKER in", "exit", "no ip access-list extended BLOCK-ATTACKER"]
    if incident.get("urpf_applied"): commands += ["interface Gi0/0.30", "no ip verify unicast source reachable-via rx", "exit"]
    if incident.get("tcp_intercept_applied"): commands += ["no ip tcp intercept list 100", "no ip tcp intercept mode intercept", "no access-list 100"]
    if incident.get("rate_limit") == "http": commands += ["interface Gi0/0.30", "no rate-limit input 5000000 1000000 2000000 conform-action transmit exceed-action drop", "exit"]
    elif incident.get("rate_limit") == "udp": commands += ["interface Gi0/0.30", "no rate-limit input 2000000 400000 800000 conform-action transmit exceed-action drop", "exit"]
    return commands
def rname(host): return ROUTER_NAMES.get(host, host)
def short_err(exc):
    s = str(exc).strip().splitlines()
    return (s[0] if s else exc.__class__.__name__)[:110]
def router_params(router, profile):
    params = dict(router)
    params.update(profile)
    params['keepalive'] = 30      # gói giữ phiên ở tầng SSH
    return params
def _run_cfg(conn, commands, profile):
    try:
        conn.enable()
        output = conn.send_config_set(commands, cmd_verify=False, read_timeout=profile["read_timeout_override"])
        if "% Invalid" in output or "% Incomplete" in output:
            return False, "syntax", "sai cú pháp"
        return True, "ok", ""
    except Exception as exc:
        return False, "error", short_err(exc)
def _close(conn):
    try: conn.disconnect()
    except Exception: pass
def _take_pooled(host):
    """Lấy phiên dựng sẵn ra dùng (chỉ khi còn sống)."""
    if not SSH_POOL_ENABLED: return None
    conn = SSH_POOL.pop(host, None)
    if conn is None: return None
    try:
        if conn.is_alive(): return conn
    except Exception: pass
    _close(conn)
    return None
def _give_back(host, conn):
    if SSH_POOL_ENABLED and SSH_POOL.get(host) is None:
        SSH_POOL[host] = conn
    else:
        _close(conn)
def ssh_push(router, commands, profile):
    """Một lần thử duy nhất: dùng phiên dựng sẵn (nếu có) hoặc mở SSH mới, vào enable, đẩy lệnh.
    Trả về (ok, status, message); status: ok | unreachable | busy | error | syntax. KHÔNG tự thử lại:
    việc thử lại và chuyển sang router khác do tầng trên quyết định để không treo cả hệ thống."""
    host = router["host"]; name = rname(host)
    lock = ROUTER_LOCKS[host]
    if not lock.acquire(timeout=profile["conn_timeout"] + profile["banner_timeout"]):
        return False, "busy", "phiên SSH trước vẫn đang chiếm router"
    try:
        conn = _take_pooled(host)
        if conn is not None:
            ok, status, msg = _run_cfg(conn, commands, profile)
            if ok or status == "syntax":
                _give_back(host, conn)
                METRIC_ROUTER_REACHABLE.labels(router=name).set(1)
                return ok, status, msg
            _close(conn)
            logging.info("↪️ [SSH] %s: phiên dựng sẵn không dùng được (%s), mở phiên mới", name, msg)
        try:
            conn = ConnectHandler(**router_params(router, profile))
        except Exception as exc:
            METRIC_ROUTER_REACHABLE.labels(router=name).set(0)
            return False, "unreachable", short_err(exc)
        METRIC_ROUTER_REACHABLE.labels(router=name).set(1)
        ok, status, msg = _run_cfg(conn, commands, profile)
        if ok or status == "syntax": _give_back(host, conn)
        else: _close(conn)
        return ok, status, msg
    finally:
        lock.release()
def pool_loop():
    """Giữ sẵn một phiên SSH tới mỗi router. Không giữ khóa router khi đang mở phiên (mở có thể mất
    tới 75 s lúc router quá tải), nên không bao giờ chặn việc đẩy cấu hình khẩn cấp."""
    first = True
    while True:
        if not first: time.sleep(POOL_CHECK_S)
        first = False
        for router in ROUTERS:
            host = router["host"]; name = rname(host)
            try:
                conn = SSH_POOL.get(host)
                if conn is not None:
                    if not ROUTER_LOCKS[host].acquire(blocking=False): continue   # đang có lệnh thật, bỏ qua lượt này
                    try:
                        conn = SSH_POOL.get(host)
                        if conn is not None:
                            try:
                                if conn.is_alive(): conn.send_command("show clock", read_timeout=10)   # giữ phiên, reset exec-timeout
                                else: raise RuntimeError("phiên đã đóng")
                            except Exception as exc:
                                logging.info("🔌 [SSH] %s: phiên dựng sẵn mất (%s), sẽ mở lại", name, short_err(exc))
                                SSH_POOL.pop(host, None); _close(conn); conn = None
                    finally:
                        ROUTER_LOCKS[host].release()
                if SSH_POOL.get(host) is None:
                    new = ConnectHandler(**router_params(router, PATIENT_SSH))
                    new.enable()
                    if SSH_POOL.get(host) is None:
                        SSH_POOL[host] = new
                        logging.info("🔌 [SSH] %s: đã dựng sẵn phiên SSH", name)
                    else:
                        _close(new)
                    METRIC_ROUTER_REACHABLE.labels(router=name).set(1)
            except Exception as exc:
                METRIC_ROUTER_REACHABLE.labels(router=name).set(0)
                logging.info("🔌 [SSH] %s: chưa dựng sẵn được phiên (%s)", name, short_err(exc))
def hsrp_force(incident_key, atk_type):
    """R1 không vào được nhưng R2 đã có biện pháp: nâng ưu tiên HSRP của R2 để R2 nhận lưu lượng."""
    cmds = []
    for iface, grp, prio, _ in HSRP_GROUPS:
        cmds += [f"interface {iface}", f"standby {grp} priority {prio}", f"standby {grp} preempt", "exit"]
    router = next((r for r in ROUTERS if r["host"] == HSRP_BACKUP_ROUTER), None)
    if router is None: return
    ok = False; msg = ""
    for attempt in range(1, 4):
        ok, status, msg = ssh_push(router, cmds, QUICK_SSH if attempt == 1 else PATIENT_SSH)
        if ok or status == "syntax": break
        time.sleep(ROUTER_RETRY_DELAY)
    with STATE_LOCK:
        inc = ACTIVE_INCIDENTS.get(incident_key)
        if inc is not None and ok: inc["hsrp_forced"] = True
    if ok:
        logging.info("🔀 [HSRP] %s đã được nâng ưu tiên lên Active (R1 không vào được)", rname(HSRP_BACKUP_ROUTER))
        notify_tg(f"🔀 <b>[CHUYỂN HSRP SANG R2]</b>\n{rname(HSRP_ACTIVE_ROUTER)} không vào được nên đã nâng ưu tiên {rname(HSRP_BACKUP_ROUTER)} "
                  f"để lưu lượng đi qua router đã có biện pháp bảo vệ.\nLoại: {html.escape(atk_type)}")
    else:
        logging.error("❌ [HSRP] không nâng được ưu tiên trên %s: %s", rname(HSRP_BACKUP_ROUTER), msg)
        notify_tg(f"🚨 <b>CẦN KIỂM TRA THỦ CÔNG:</b> không chuyển được HSRP sang {rname(HSRP_BACKUP_ROUTER)} ({html.escape(msg)}).")
def hsrp_revert(incident_key):
    """Trả ưu tiên HSRP của R2 về mức cũ trước khi gỡ biện pháp."""
    with STATE_LOCK:
        inc = ACTIVE_INCIDENTS.get(incident_key)
        if not inc or not inc.get("hsrp_forced"): return
    cmds = []
    for iface, grp, _, normal in HSRP_GROUPS:
        cmds += [f"interface {iface}", f"standby {grp} priority {normal}", "exit"]
    router = next((r for r in ROUTERS if r["host"] == HSRP_BACKUP_ROUTER), None)
    if router is None: return
    ok = False; msg = ""
    for attempt in range(1, 4):
        ok, status, msg = ssh_push(router, cmds, QUICK_SSH if attempt == 1 else PATIENT_SSH)
        if ok or status == "syntax": break
        time.sleep(ROUTER_RETRY_DELAY)
    if ok:
        with STATE_LOCK:
            inc = ACTIVE_INCIDENTS.get(incident_key)
            if inc is not None: inc["hsrp_forced"] = False
        logging.info("🔀 [HSRP] đã trả ưu tiên %s về mức bình thường", rname(HSRP_BACKUP_ROUTER))
    else:
        notify_tg(f"🚨 <b>CẦN KIỂM TRA THỦ CÔNG:</b> chưa trả được ưu tiên HSRP của {rname(HSRP_BACKUP_ROUTER)} về mức cũ ({html.escape(msg)}).")
def ensure_recovery(incident_key, atk_type):
    """Bảo đảm có đúng một luồng khôi phục cho sự cố (khóa không chờ nên gọi nhiều lần vẫn an toàn)."""
    if RECOVERY_LOCKS[incident_key].locked(): return
    threading.Thread(target=auto_recovery, args=(incident_key, atk_type), daemon=True).start()
def router_worker(incident_key, atk_type, router, commands, desc, mode, t0, results, done_evt):
    """Luồng riêng cho một router. mode='apply' (áp biện pháp) hoặc 'remove' (gỡ biện pháp).
    Lần 1 dùng profile nhanh; nếu thất bại thì thử lại ở nền bằng profile kiên nhẫn cho tới khi
    thành công, hết ROUTER_MAX_ATTEMPTS lần, hoặc sự cố đã bị hủy/đóng."""
    host = router["host"]; name = rname(host)
    track = "pending" if mode == "apply" else "applied"
    ok = False; status = "unreachable"; msg = ""
    with STATE_LOCK: snap = dict(ACTIVE_INCIDENTS.get(incident_key) or {})   # cờ biện pháp, dùng nếu phải gỡ vội
    for attempt in range(1, ROUTER_MAX_ATTEMPTS + 1):
        with STATE_LOCK:
            inc = ACTIVE_INCIDENTS.get(incident_key)
            if inc is None or host not in inc[track]:
                status, msg = "cancelled", "sự cố đã đóng hoặc đã hủy"
                break
        profile = QUICK_SSH if attempt == 1 else PATIENT_SSH
        ok, status, msg = ssh_push(router, commands, profile)
        if attempt == 1:
            results[host] = (ok, status, msg)
            done_evt.set()
        if ok:
            logging.info("✅ [ROUTER] %s: %s thành công ở lần thử %d (%s)", name, "Cấu hình" if mode == "apply" else "Gỡ cấu hình", attempt, desc)
            break
        logging.warning("⚠️ [SSH] %s: lần %d/%d thất bại (%s)%s", name, attempt, ROUTER_MAX_ATTEMPTS, msg,
                        "" if attempt == 1 else " [thử lại nền]")
        if status == "syntax": break          # sai cú pháp thì thử lại cũng vô ích
        if attempt == 1:
            logging.info("↪️ [SSH] %s không vào được ngay: chuyển sang router còn lại, %s sẽ được thử lại ở nền", name, name)
        time.sleep(min(ROUTER_RETRY_DELAY * (2 ** (attempt - 1)), ROUTER_RETRY_MAX_DELAY))   # lùi dần: 5, 10, 20 s
    if host not in results:
        results[host] = (ok, status, msg); done_evt.set()
    # ---- cập nhật trạng thái sau kết quả cuối ----
    with STATE_LOCK:
        inc = ACTIVE_INCIDENTS.get(incident_key)
        if inc is None:
            orphan = ok and mode == "apply"      # áp xong đúng lúc sự cố đã đóng: phải gỡ ngay, không để cấu hình mồ côi
        else:
            orphan = False
    if inc is None:
        if orphan:
            logging.warning("🧹 [ROUTER] %s: cấu hình áp muộn khi sự cố đã đóng → gỡ ngay", name)
            ssh_push(router, cleanup_commands(snap), PATIENT_SSH)
        return
    with STATE_LOCK:
        late = bool(inc.get("reported"))
        if ok:
            if mode == "apply":
                inc["pending"].discard(host); inc["applied"].add(host)
                inc.setdefault("t_applied", time.time())
                cleaning = inc.get("cleaning", False)
            else:
                inc["applied"].discard(host); cleaning = False
        else:
            if status != "cancelled": inc[track].discard(host); inc.setdefault("failed", {})[host] = msg
            cleaning = False
    if mode == "apply":
        if ok:
            ensure_recovery(incident_key, atk_type)
            if cleaning:       # biện pháp vừa áp xong thì sự cố đã chuyển sang giai đoạn gỡ: gỡ luôn router này
                ssh_push(router, cleanup_commands(inc), PATIENT_SSH)
                with STATE_LOCK: inc["applied"].discard(host)
            elif late:
                notify_tg(f"✅ <b>[BỔ SUNG BIỆN PHÁP]</b>\n📡 {name} đã được cấu hình sau {time.time()-t0:.0f} giây (thử lại nền).\n🛠 {html.escape(desc)}")
        elif status != "cancelled":
            notify_tg(f"🚨 <b>CẦN KIỂM TRA THỦ CÔNG:</b> {name} không thể cấu hình ({html.escape(msg)}) - traffic tấn công vẫn có thể đi qua router này.")
            with STATE_LOCK:
                inc2 = ACTIVE_INCIDENTS.get(incident_key)
                dead = inc2 is not None and not inc2["applied"] and not inc2["pending"]
                if dead: ACTIVE_INCIDENTS.pop(incident_key, None)
            if dead:
                notify_tg(f"❌ <b>ỨNG PHÓ THẤT BẠI</b>\nLoại: {html.escape(atk_type)}\nChi tiết: Không router nào nhận được cấu hình sau {ROUTER_MAX_ATTEMPTS} lần thử.")
    else:
        if ok and try_close_incident(incident_key, atk_type):
            notify_tg(f"🛡 <b>SỰ CỐ ĐÃ KẾT THÚC</b>\nLoại: {html.escape(atk_type)}\n📡 <b>Trạng thái:</b> Đã gỡ xong cấu hình trên tất cả router.\n✅ Đã gỡ các policy bảo vệ.")
        elif not ok and status != "cancelled":
            notify_tg(f"🚨 <b>CẦN KIỂM TRA THỦ CÔNG:</b> {name} không gỡ được cấu hình ({html.escape(msg)}) - cần gỡ thủ công trên router này.")
def try_close_incident(incident_key, atk_type):
    """Đóng sự cố khi không còn router nào đang giữ hoặc đang chờ cấu hình. Chỉ một luồng thắng."""
    with STATE_LOCK:
        inc = ACTIVE_INCIDENTS.get(incident_key)
        if inc is None or inc["applied"] or inc["pending"]: return False
        ACTIVE_INCIDENTS.pop(incident_key, None)
    metrics_mark_removed(incident_key, atk_type)
    return True
def run_on_routers(incident_key, atk_type, commands, desc, mode, hosts=None):
    """Chạy lệnh trên các router SONG SONG, trả về (results, threads, t0).
    Chờ lần thử đầu: xong cả hai, hoặc đã có một router thành công thì chỉ chờ router kia thêm
    FIRST_PASS_GRACE giây, tối đa FIRST_PASS_MAX_WAIT giây. Router chưa xong vẫn chạy tiếp ở nền."""
    t0 = time.time(); results = {}; evts = {}; threads = []
    for router in ROUTERS:
        if hosts is not None and router["host"] not in hosts: continue
        evts[router["host"]] = threading.Event()
        th = threading.Thread(target=router_worker, daemon=True,
                              args=(incident_key, atk_type, router, commands, desc, mode, t0, results, evts[router["host"]]))
        th.start(); threads.append(th)
    first_ok = None
    while time.time() - t0 < FIRST_PASS_MAX_WAIT:
        if all(e.is_set() for e in evts.values()): break
        if first_ok is None and any(r[0] for r in list(results.values())): first_ok = time.time()
        if first_ok is not None and time.time() - first_ok >= FIRST_PASS_GRACE: break
        time.sleep(0.2)
    return results, threads, t0
def describe_first_pass(results, incident_key):
    """Chuỗi trạng thái từng router sau lần thử đầu."""
    ok_names, bad = [], []
    with STATE_LOCK:
        inc = ACTIVE_INCIDENTS.get(incident_key) or {}
        pending = set(inc.get("pending", set())); applied = set(inc.get("applied", set()))
    for router in ROUTERS:
        host = router["host"]; name = rname(host); r = results.get(host)
        if host in applied or (r and r[0]): ok_names.append(name)
        elif r and r[1] == "syntax": bad.append(f"{name} (Sai cú pháp)")
        elif host in pending or r is None: bad.append(f"{name} (chưa vào được, đang thử lại nền)")
        else: bad.append(f"{name} ({r[2] or r[1]})")
    if ok_names and not bad: return "Thành công trên cả 2 Router."
    if ok_names: return f"OK: {', '.join(ok_names)} | Lỗi: {', '.join(bad)}"
    return "Chưa router nào nhận được cấu hình: " + ", ".join(bad)
def auto_recovery(incident_key, atk_type):
    """Quyết định GIỮ hay GỠ biện pháp theo ngưỡng, mỗi RECOVERY_POLL_S giây:
        r_now <= θ (θ = RECOVERY_PCT% x đường cơ sở)  -> lần đo AN TOÀN, bộ đếm +1
        r_now >  θ hoặc không đo được                -> bộ đếm về 0, GIỮ biện pháp
    Đủ RECOVERY_SAFE_CHECKS lần an toàn liên tiếp mới gỡ. Tấn công không có timeout nên vòng lặp
    không giới hạn số lần, cứ RECOVERY_STATUS_EVERY_S giây lại nhắc Telegram một lần.
    Đường cơ sở dùng để tính θ là giá trị THẤP HƠN giữa lúc bắt đầu sự cố và hiện tại: tấn công
    kéo dài làm trung vị 10 phút bị kéo lên; nếu không chốt lại thì θ tăng theo và lưu lượng tấn
    công bị coi nhầm là an toàn."""
    lock = RECOVERY_LOCKS[incident_key]
    if not lock.acquire(blocking=False): return
    try:
        logging.info("🔄 [AUTO-RECOVERY] Bắt đầu giám sát cho %s", atk_type)
        check_query, baseline_query, is_slowloris = get_metrics_for_attack(atk_type, RECOVERY_RATE_WINDOW)
        safe_count = 0
        last_seen = None
        t_status = time.time()
        while True:
            time.sleep(RECOVERY_POLL_S)
            with STATE_LOCK:
                incident = ACTIVE_INCIDENTS.get(incident_key)
                if not incident: return                       # sự cố đã đóng ở nơi khác
                seen = incident.get("last_critical_ts")
                frozen = incident.get("baseline")
                t_applied = incident.get("t_applied") or incident.get("t_start") or time.time()
            if seen != last_seen:                             # lại có alert Critical → coi như chưa yên
                last_seen, safe_count = seen, 0
            current = query_prometheus(check_query)
            if current is None:
                safe_count = 0
                logging.info("  -> %s: không đo được lưu lượng → GIỮ biện pháp", atk_type)
                continue
            if is_slowloris:
                base = None
            else:
                live = query_prometheus(baseline_query)
                cands = [b for b in (frozen, live) if b is not None and b > 0]
                base = min(cands) if cands else None
            limit, unit = recovery_limit(atk_type, base)
            if limit is None or limit <= 0:
                safe_count = 0
                logging.info("  -> %s: chưa có đường cơ sở → GIỮ biện pháp", atk_type)
                continue
            if current <= limit:
                safe_count += 1
                logging.info("  -> %s an toàn %d/%d (%.1f <= %.1f %s)", atk_type, safe_count, RECOVERY_SAFE_CHECKS, current, limit, unit)
            else:
                if safe_count:
                    logging.info("  -> %s lưu lượng tăng lại, bộ đếm về 0", atk_type)
                safe_count = 0
                logging.info("  -> %s vẫn còn tấn công (%.1f > %.1f %s) → GIỮ biện pháp", atk_type, current, limit, unit)
                if time.time() - t_status >= RECOVERY_STATUS_EVERY_S:
                    t_status = time.time()
                    notify_tg(f"⏳ <b>TẤN CÔNG VẪN TIẾP DIỄN</b> - {html.escape(atk_type)}\n"
                              f"Hiện tại <b>{current:.0f} {unit}</b> &gt; ngưỡng an toàn {limit:.0f} {unit}.\n"
                              f"Đã giữ biện pháp {(time.time() - t_applied) / 60:.1f} phút.")
            if safe_count < RECOVERY_SAFE_CHECKS: continue

            # ---- GỠ CẤU HÌNH: song song trên mọi router đang giữ biện pháp ----
            with STATE_LOCK:
                incident = ACTIVE_INCIDENTS.get(incident_key)
                if not incident: return
                if incident.get("last_critical_ts") != last_seen:   # vừa có alert mới
                    safe_count = 0; continue
                commands = cleanup_commands(incident)
                incident["cleaning"] = True
                incident["pending"].clear()                   # hủy các lần thử áp biện pháp đang chạy nền
                hosts = set(incident["applied"])
            if not commands or not hosts:
                if try_close_incident(incident_key, atk_type):
                    notify_tg(f"🛡 <b>SỰ CỐ ĐÃ KẾT THÚC</b>\nLoại: {html.escape(atk_type)}\nLưu lượng đã về mức an toàn, không còn cấu hình nào cần gỡ.")
                return
            hsrp_revert(incident_key)                         # trả HSRP về mức cũ trước, rồi mới gỡ biện pháp
            logging.info("🧹 [AUTO-RECOVERY] Đủ %d lần an toàn liên tiếp → gỡ cấu hình trên %s",
                         RECOVERY_SAFE_CHECKS, ", ".join(rname(h) for h in sorted(hosts)))
            results, threads, t0 = run_on_routers(incident_key, atk_type, commands, "Auto-Recovery", "remove", hosts)
            for th in threads: th.join(timeout=max(1, FIRST_PASS_MAX_WAIT - (time.time() - t0)))
            if try_close_incident(incident_key, atk_type):
                failed = [rname(h) for h, r in results.items() if not r[0]]
                detail = "Thành công trên cả 2 Router." if not failed else f"Đã gỡ xong (có thử lại nền: {', '.join(failed)})."
                notify_tg(
                    f"🛡 <b>SỰ CỐ ĐÃ KẾT THÚC</b>\nLoại: {html.escape(atk_type)}\n"
                    f"📉 Lưu lượng hiện tại <b>{current:.0f} {unit}</b> ≤ ngưỡng an toàn {limit:.0f} {unit} "
                    f"liên tục {RECOVERY_SAFE_CHECKS * RECOVERY_POLL_S:g} s ⇒ coi như tấn công đã dừng.\n"
                    f"⏱ Đã giữ biện pháp: {(time.time() - t_applied) / 60:.1f} phút\n"
                    f"📡 <b>Trạng thái:</b> {detail}\n✅ Đã gỡ các policy bảo vệ."
                )
            else:
                with STATE_LOCK:
                    left = ", ".join(rname(h) for h in sorted((ACTIVE_INCIDENTS.get(incident_key) or {}).get("applied", [])))
                if left:
                    notify_tg(f"⚠️ <b>KHÔI PHỤC CHƯA HOÀN TẤT</b>\nLoại: {html.escape(atk_type)}\nChi tiết: còn cấu hình trên {left}, SOAR đang thử gỡ lại ở nền.")
            return
    finally:
        lock.release()

def process_queue():
    while True:
        _, _, alert = alert_queue.get()
        start_time = time.time()
        try:
            labels = alert.get("labels", {})
            atk_type = labels.get("attack_type", "Unknown")
            severity = labels.get("severity", "warning").lower()
            action = labels.get("action", "alert_only").lower()
            cause = alert.get("annotations", {}).get("cause", "")
            atk_upper = atk_type.upper()
            # Đồng bộ logic lấy metric với Alert Rules mới
            if "UDP" in atk_upper:
                pps_q, bps_q, baseline_q = 'sum(rate(goflow_packets_total{dst_ip="10.0.20.10", proto="UDP"}[1m]))', 'sum(rate(goflow_bytes_total{dst_ip="10.0.20.10", proto="UDP"}[1m])) * 8', BASELINE_UDP_QUERY
            elif "HIGH TCP CONNECTIONS" in atk_upper or "SLOWLORIS" in atk_upper:
                pps_q, bps_q, baseline_q = 'sum(rate(goflow_packets_total{dst_ip="10.0.20.10", proto="TCP", dst_port="80"}[1m]))', 'sum(rate(goflow_bytes_total{dst_ip="10.0.20.10", proto="TCP", dst_port="80"}[1m])) * 8', BASELINE_TCP_QUERY
            else:
                pps_q, bps_q, baseline_q = 'sum(rate(goflow_packets_total{dst_ip="10.0.20.10", proto="TCP", dst_port="80"}[1m]))', 'sum(rate(goflow_bytes_total{dst_ip="10.0.20.10", proto="TCP", dst_port="80"}[1m])) * 8', BASELINE_TCP_QUERY
            pps = query_prometheus(pps_q)
            bps = query_prometheus(bps_q)
            baseline = query_prometheus(baseline_q)
            ratio = (pps / baseline * 100) if pps is not None and baseline and baseline > 0 else None
            
            # Chỉ lấy tcp_conn nếu là High TCP Connections
            tcp_conn = query_prometheus('node_netstat_Tcp_CurrEstab') if ("HIGH TCP CONNECTIONS" in atk_upper or "SLOWLORIS" in atk_upper) else None
            
            pps_text = f"{pps:.0f} pps" if pps is not None else "N/A"
            bps_text = f"{bps / 1_000_000:.2f} Mbps" if bps is not None else "N/A"
            ratio_text = f"{ratio:.0f}% baseline" if ratio is not None else "N/A"
            safe_type = html.escape(str(atk_type))
            safe_cause = html.escape(str(cause))
            logging.info("🚨 [WEBHOOK] Nhận Alert: %s - Mức độ: %s", safe_type, severity.upper())
            if severity != "critical" or action == "alert_only":
                msg = (f"⚠️ <b>[CẢNH BÁO - WARNING]</b>\n"
                       f"🎯 <b>Mục tiêu:</b> Web Server (10.0.20.10)\n"
                       f"🔍 <b>Dấu hiệu:</b> {safe_type}\n"
                       f"📊 <b>Tốc độ:</b> {pps_text} ({ratio_text})\n"
                       f"📡 <b>Băng thông:</b> {bps_text}\n"
                       + (f"🔗 <b>Kết nối TCP:</b> {tcp_conn:.0f}\n" if tcp_conn is not None else "")
                       + f"💡 <b>Nguyên nhân:</b> {safe_cause}\nHệ thống chỉ cảnh báo, chưa tự động chặn.")
                notify_tg(msg)
                continue
            incident_key = f"{atk_type}:{action}"
            with STATE_LOCK: already = incident_key in ACTIVE_INCIDENTS
            if already:
                with STATE_LOCK:
                    inc_d = ACTIVE_INCIDENTS.get(incident_key)
                    if inc_d is not None: inc_d["last_critical_ts"] = time.time()   # alert còn firing → bộ đếm an toàn về 0
                logging.info("ℹ️ [SOAR] %s đã có biện pháp đang hoạt động hoặc đang được áp lại, bỏ qua cảnh báo trùng", incident_key)
                ensure_recovery(incident_key, atk_type)   # nếu luồng khôi phục cũ đã dừng thì mở lại
                continue
            top_ips = get_top_attacker_ips(atk_type)
            attacker_info = html.escape(", ".join(top_ips[:5])) if top_ips else "Không xác định"
            critical_msg = (f"🚨 <b>[TẤN CÔNG NGUY HIỂM - CRITICAL]</b>\n"
                            f"🎯 <b>Mục tiêu:</b> Web Server (10.0.20.10)\n"
                            f"🔍 <b>Loại:</b> {safe_type}\n"
                            f"📊 <b>Tốc độ:</b> {pps_text} ({ratio_text})\n"
                            f"📡 <b>Băng thông:</b> {bps_text}\n"
                            f"📍 <b>Top IP:</b> <code>{attacker_info}</code>\n"
                            "🤖 SOAR đang triển khai biện pháp ứng phó.")
            notify_tg(critical_msg)      # bất đồng bộ: không chờ Telegram, đẩy cấu hình ngay
            commands = []
            incident = {"acl_applied": False, "urpf_applied": False, "tcp_intercept_applied": False, "rate_limit": None}
            action_desc = ""
            if action in ("tcp_intercept", "multi_source_block"):
                # Thứ tự: chặn IP nguồn ở cổng vào trước (bỏ gói rẻ nhất, giảm tải CPU sớm nhất, vì lệnh đẩy xuống
                # chậm khi router đang quá tải), rồi mới bật TCP Intercept và uRPF. Nội dung cấu hình không đổi.
                commands = ["ip cef"]
                if top_ips:
                    commands.append("ip access-list extended BLOCK-ATTACKER")
                    for seq, ip in enumerate(top_ips[:15], start=10):
                        commands.append(f"{seq}0 deny ip host {ip} any")
                    commands += ["10000 permit ip any any", "exit", "interface Gi0/0.30", "ip access-group BLOCK-ATTACKER in", "exit"]
                    incident["acl_applied"] = True
                commands += ["access-list 100 permit tcp any host 10.0.20.10 eq 80", "ip tcp intercept mode intercept", "ip tcp intercept list 100",
                             "interface Gi0/0.30", "ip verify unicast source reachable-via rx", "exit"]
                incident["tcp_intercept_applied"] = True
                incident["urpf_applied"] = True
                action_desc = "Bật uRPF + TCP Intercept" + (" + Chặn IP" if top_ips else "")
            elif action == "rate_limit_udp":
                commands = ["interface Gi0/0.30", "rate-limit input 2000000 400000 800000 conform-action transmit exceed-action drop", "exit"]
                incident["rate_limit"] = "udp"
                action_desc = "Rate-limit UDP (2Mbps)"
            elif action == "rate_limit_http":
                commands = ["interface Gi0/0.30", "rate-limit input 5000000 1000000 2000000 conform-action transmit exceed-action drop", "exit"]
                incident["rate_limit"] = "http"
                action_desc = "Rate-limit HTTP (5Mbps)"
            else:
                notify_tg(f"⚠️ Action không hỗ trợ: {html.escape(action)}.")
                continue
            with STATE_LOCK:
                incident.update({"applied": set(), "pending": {r["host"] for r in ROUTERS},
                                 "baseline": baseline, "cleaning": False, "reported": False,
                                 "t_start": time.time(), "last_critical_ts": time.time()})
                ACTIVE_INCIDENTS[incident_key] = incident
            # Đẩy cấu hình xuống R1 và R2 song song; router nào không vào được ngay sẽ được thử lại ở nền.
            results, threads, t0 = run_on_routers(incident_key, atk_type, commands, action_desc, "apply")
            detail_msg = describe_first_pass(results, incident_key)
            with STATE_LOCK:
                inc = ACTIVE_INCIDENTS.get(incident_key)
                applied_now = bool(inc and inc["applied"])
                r1_stuck = bool(inc and HSRP_ACTIVE_ROUTER in inc["pending"] and HSRP_BACKUP_ROUTER in inc["applied"])
                pending_now = sorted(rname(h) for h in (inc["pending"] if inc else []))
                if inc is not None: inc["reported"] = True
            unreachable = pending_now
            escalation = (
                f"\n🚨 <b>CẦN KIỂM TRA THỦ CÔNG:</b> {html.escape(', '.join(unreachable))} "
                f"chưa được bảo vệ - SOAR đang thử lại ở nền, traffic tấn công vẫn có thể đi qua router này."
                if unreachable else ""
            )
            if applied_now:
                elapsed = (time.time() - start_time) * 1000
                metrics_mark_applied(incident_key, atk_type, action,
                                     top_ips[:15] if incident["acl_applied"] else [], elapsed / 1000.0)
                cmd_text = html.escape("\n".join(commands))
                limit_t, unit_t = recovery_limit(atk_type, baseline)
                hold_s = RECOVERY_SAFE_CHECKS * RECOVERY_POLL_S
                recover_txt = (f"⏳ SOAR giữ biện pháp cho tới khi lưu lượng ≤ <b>{limit_t:.0f} {unit_t}</b> "
                               f"({'ngưỡng kết nối bình thường' if unit_t == 'kết nối' else f'{RECOVERY_PCT}% baseline trước tấn công ≈ {baseline:.0f} pps'}) "
                               f"liên tục {hold_s:g} s thì mới gỡ; tấn công còn tiếp diễn thì không gỡ."
                               if limit_t else "⏳ SOAR đang theo dõi điều kiện phục hồi.")
                notify_tg(
                    f"{'🚨' if unreachable else '✅'} <b>[ĐÃ ÁP DỤNG BIỆN PHÁP]</b>\n"
                    f"⚡ <b>Thời gian:</b> {elapsed:.0f} ms\n"
                    f"🛠 <b>Hành động:</b> {html.escape(action_desc)}\n"
                    f"📡 <b>Trạng thái:</b> {detail_msg}\n\n"
                    f"💻 <b>Cấu hình đã đẩy:</b>\n<pre>{cmd_text}</pre>\n"
                    f"{escalation}\n"
                    f"{recover_txt}"
                )
                ensure_recovery(incident_key, atk_type)
                if HSRP_FAILOVER and r1_stuck:
                    threading.Thread(target=hsrp_force, args=(incident_key, atk_type), daemon=True).start()
            elif pending_now:
                notify_tg(f"⏳ <b>CHƯA ÁP DỤNG ĐƯỢC BIỆN PHÁP</b>\nLoại: {safe_type}\nChi tiết: {detail_msg}{escalation}\nSOAR tiếp tục thử lại ở nền và sẽ báo khi có router nhận được cấu hình.")
            else:
                notify_tg(f"❌ <b>ỨNG PHÓ THẤT BẠI</b>\nLoại: {safe_type}\nChi tiết: {detail_msg}{escalation}")
                with STATE_LOCK: ACTIVE_INCIDENTS.pop(incident_key, None)
        except Exception as exc:
            logging.exception("Lỗi xử lý alert: %s", exc)
        finally:
            alert_queue.task_done()
threading.Thread(target=process_queue, daemon=True).start()
@app.route('/webhook', methods=['POST'])
def webhook():
    data = request.get_json(silent=True)
    if not data or not isinstance(data.get("alerts"), list):
        return "Bad Request", 400
    now = time.time()
    for alert in data["alerts"]:
        status = alert.get("status", "")
        labels = alert.get("labels", {})
        atk_type = labels.get("attack_type", "Unknown")
        severity = labels.get("severity", "warning").lower()
        cache_key = f"{atk_type}_{severity}"
        if status == "resolved": continue
        if status != "firing": continue
        
        cooldown = 60 if severity == "warning" else 10
        if now - ALERT_CACHE.get(cache_key, 0) < cooldown: continue
        ALERT_CACHE[cache_key] = now
        alert_queue.put((0 if severity == "critical" else 1, now, alert))
        METRIC_ALERTS_RECEIVED.labels(attack_type=atk_type, severity=severity).inc()
    return "OK", 200
@app.route('/metrics')
def metrics():
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)
if __name__ == '__main__':
    logging.info("Khởi động SOAR Engine (Đồng bộ Alert Rules mới)...")
    if SSH_POOL_ENABLED:
        threading.Thread(target=pool_loop, daemon=True).start()   # dựng sẵn phiên SSH tới R1, R2
    app.run(host='0.0.0.0', port=5000, threaded=True)