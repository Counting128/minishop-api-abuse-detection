"""Traffic hợp lệ cho mini shop (Locust, chạy trên Client) — hiệu chỉnh ngưỡng rate limit + module hành vi.

Mỗi user ảo đăng nhập bằng một tài khoản trong users.csv (seed.py sinh, gitignore) rồi cư xử như người mua
thật: xem sản phẩm, hồ sơ, danh sách đơn, mở chi tiết đơn CỦA CHÍNH MÌNH, thỉnh thoảng refresh.
Traffic sạch tuyệt đối không dò ID đơn người khác (là KB2) và mặc định không đăng nhập sai (là KB1), để mọi
sự kiện behavior / 429 xuất hiện khi chạy Locust đều là dương tính giả cần hiệu chỉnh.

Chạy (từ thư mục locust/, users.csv nằm cạnh file này):
    locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 5m --csv results/u50

Mọi user Locust đi ra từ CÙNG một IP (Client) nên chung một bucket limit_req của Nginx
(rate=50r/s burst=100). wait_time 1–5 s ≈ 0,33 req/s mỗi user → ~150 user mới chạm 50 r/s.

DPoP: mỗi user ảo giữ một khóa riêng (common/dpop.py) và LUÔN gửi proof ở login/refresh/logout như frontend
(DPOP=off thì server bỏ qua). Request API dùng scheme theo `token_type` server trả: "Bearer" hoặc "DPoP" + proof
có `ath`. Nhờ vậy một file chạy được ở cả Before lẫn After. `--host` PHẢI trùng PUBLIC_BASE_URL của server
(htu trong proof = host + path), nếu không DPOP=on sẽ từ chối mọi proof.

Hiệu chỉnh ngưỡng module hành vi (điểm 5 tuần 4) — người thật cũng gõ sai mật khẩu, và mọi user Locust
chung một IP (giống văn phòng/ký túc xá sau NAT), nên đây chính là nguồn báo động nhầm của stuffing_suspect /
login_fail_global:
    --typo-rate 0.1     xác suất mỗi lần đăng nhập gõ sai mật khẩu 1 lần trước khi gõ đúng (mặc định 0 = sạch)
    --relogin-weight 1  trọng số task "đăng xuất rồi đăng nhập lại" (mặc định 0 = chỉ đăng nhập lúc bắt đầu)
    --username-typo-rate 0.02  xác suất mỗi lần đăng nhập gõ sai USERNAME 1 lần trước (mặc định 0). Từ tuần 5
                        stuffing_suspect chỉ đếm username KHÔNG TỒN TẠI, nên đây mới là nguồn báo nhầm của nó;
                        --typo-rate (sai mật khẩu) chỉ còn ảnh hưởng login_fail_global và luật Wazuh 100202.
                        Mỗi lần gõ sai sinh một biến thể ngẫu nhiên (đảo/thiếu/thừa ký tự) — trường hợp xấu nhất
                        cho bộ đếm distinct. Phân tích sau lượt chạy: locust/analyze_login_fp.py.
Các tham số này là ĐẦU VÀO thí nghiệm, không phải số liệu thật về người dùng: quét vài giá trị rồi báo cáo
ngưỡng chịu được tới đâu, không chọn một giá trị cho vừa kết quả.
"""

import csv
import itertools
import random
import sys
import threading
from pathlib import Path

import urllib3
from locust import HttpUser, between, events, task

# Cert tự ký của lab (deploy/gen-cert.sh): tắt kiểm cert và cảnh báo tương ứng.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# common/ nằm ở gốc repo (cạnh locust/): thêm vào sys.path để chạy thẳng `locust -f locustfile.py` từ locust/.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.dpop import DPoPKey  # noqa: E402

USERS_CSV = Path(__file__).with_name("users.csv")

# Tổng trọng số các task còn lại của Shopper (5 + 3 + 2 + 2 + 1); dùng để quy --relogin-weight ra xác suất.
_OTHER_TASK_WEIGHT = 13


@events.init_command_line_parser.add_listener
def _add_arguments(parser) -> None:
    parser.add_argument("--typo-rate", type=float, default=0.0,
                        help="xác suất một lần đăng nhập gõ sai mật khẩu 1 lần trước (0..1, mặc định 0)")
    parser.add_argument("--username-typo-rate", type=float, default=0.0,
                        help="xác suất một lần đăng nhập gõ sai username 1 lần trước (0..1, mặc định 0)")
    parser.add_argument("--relogin-weight", type=float, default=0.0,
                        help="trọng số task đăng xuất rồi đăng nhập lại (mặc định 0 = tắt)")


def _mistype(username: str) -> str:
    """Một biến thể gõ nhầm của username: đảo hai ký tự kề nhau, thiếu một ký tự, hoặc gõ đúp một ký tự.

    Kết quả luôn khác bản gốc và không rỗng. Có thể tình cờ trùng một username có thật (server sẽ ghi
    wrong_password thay vì unknown_user) — người thật cũng vậy, nên không lọc."""
    for _ in range(10):
        i = random.randrange(len(username))
        kind = random.choice(("swap", "drop", "double"))
        if kind == "swap" and len(username) > 1:
            j = min(i, len(username) - 2)
            typo = username[:j] + username[j + 1] + username[j] + username[j + 2:]
        elif kind == "drop" and len(username) > 1:
            typo = username[:i] + username[i + 1:]
        else:
            typo = username[:i] + username[i] + username[i:]
        if typo and typo != username:
            return typo
    return username + username[-1]


def _load_accounts() -> list[tuple[str, str]]:
    if not USERS_CSV.exists():
        raise SystemExit(f"Không thấy {USERS_CSV}: chạy seed.py trên Web Server rồi chép users.csv sang (docs/lab-setup.md)")
    lines = [line for line in USERS_CSV.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    return [(row["username"], row["password"]) for row in csv.DictReader(lines)]


_accounts = itertools.cycle(_load_accounts())
_accounts_lock = threading.Lock()


def _next_account() -> tuple[str, str]:
    # Chia đều tài khoản cho các user ảo; nhiều user ảo hơn số tài khoản thì một tài khoản có nhiều
    # phiên (family khác nhau) — giống một người đăng nhập trên nhiều thiết bị.
    with _accounts_lock:
        return next(_accounts)


class Shopper(HttpUser):
    wait_time = between(1, 5)

    def on_start(self) -> None:
        self.client.verify = False
        self.username, self.password = _next_account()
        self.token: str | None = None
        self.token_type = "Bearer"
        self.dpop_key = DPoPKey.generate()
        self.order_ids: list[int] = []
        self._login()
        self._load_my_orders()

    def on_stop(self) -> None:
        if self.token:
            self._logout()

    # --- auth ---

    def _proof(self, method: str, path: str, ath: str | None = None) -> str:
        return self.dpop_key.make_proof(method, self.host.rstrip("/") + path, access_token=ath)

    def _auth_headers(self, method: str, path: str) -> dict[str, str]:
        headers = {"Authorization": f"{self.token_type} {self.token}"}
        if self.token_type == "DPoP":
            headers["DPoP"] = self._proof(method, path, ath=self.token)
        return headers

    def _take(self, response) -> None:
        body = response.json()
        self.token, self.token_type = body["access_token"], body.get("token_type", "Bearer")

    def _logout(self) -> None:
        self.client.post("/auth/logout", headers={"DPoP": self._proof("POST", "/auth/logout")}, name="/auth/logout")
        self.token = None

    def _login(self) -> None:
        username_typo_rate = self.environment.parsed_options.username_typo_rate
        if username_typo_rate > 0 and random.random() < username_typo_rate:
            # Gõ nhầm username (mật khẩu đúng): server ghi unknown_user — thứ stuffing_suspect đếm.
            with self.client.post(
                "/auth/login",
                json={"username": _mistype(self.username), "password": self.password},
                headers={"DPoP": self._proof("POST", "/auth/login")},
                name="/auth/login (gõ sai username)",
                catch_response=True,
            ) as response:
                if response.status_code == 401:
                    response.success()
        typo_rate = self.environment.parsed_options.typo_rate
        if typo_rate > 0 and random.random() < typo_rate:
            # Người thật gõ nhầm 1 lần: 401 này là hành vi hợp lệ, không tính lỗi Locust; đặt tên riêng để đếm được.
            with self.client.post(
                "/auth/login",
                json={"username": self.username, "password": self.password + "x"},
                headers={"DPoP": self._proof("POST", "/auth/login")},
                name="/auth/login (gõ sai)",
                catch_response=True,
            ) as response:
                if response.status_code == 401:
                    response.success()
        with self.client.post(
            "/auth/login",
            json={"username": self.username, "password": self.password},
            headers={"DPoP": self._proof("POST", "/auth/login")},
            name="/auth/login",
            catch_response=True,
        ) as response:
            if response.status_code == 200:
                self._take(response)
            else:
                # users.csv lệch với DB (chưa seed lại?) — báo lỗi rõ thay vì sinh traffic đăng nhập sai.
                self.token = None
                response.failure(f"login {self.username} thất bại: {response.status_code}")

    def _refresh(self) -> bool:
        with self.client.post(
            "/auth/refresh",
            headers={"DPoP": self._proof("POST", "/auth/refresh")},
            name="/auth/refresh",
            catch_response=True,
        ) as response:
            if response.status_code == 200:
                self._take(response)
                return True
            response.success()  # 401 ở đây là hết phiên, xử lý bằng đăng nhập lại chứ không tính lỗi
            return False

    def _get(self, path: str, name: str | None = None, auth: bool = True):
        """GET như frontend: gắn token (+ proof khi DPoP); 401 thì refresh một lần (hết phiên thì đăng nhập lại) rồi thử lại."""
        if auth and not self.token:
            self._login()
        headers = self._auth_headers("GET", path) if auth and self.token else {}
        with self.client.get(path, headers=headers, name=name or path, catch_response=True) as response:
            expired = auth and response.status_code == 401
            if expired:
                # Access token hết hạn (ACCESS_TOKEN_TTL_S=300) là bình thường, không tính lỗi; refresh rồi thử lại.
                response.success()
        if expired:
            if not self._refresh():
                self._login()
            if self.token:
                response = self.client.get(path, headers=self._auth_headers("GET", path), name=name or path)
        return response

    def _load_my_orders(self) -> None:
        response = self._get("/api/me/orders")
        if response.status_code == 200:
            self.order_ids = [order["id"] for order in response.json()]

    # --- hành vi người mua (trọng số ~ tần suất) ---

    @task(5)
    def browse_products(self) -> None:
        self._get("/api/products", auth=False)

    @task(3)
    def my_orders(self) -> None:
        self._load_my_orders()

    @task(2)
    def order_detail(self) -> None:
        # Chỉ ID lấy từ /api/me/orders: không bao giờ chạm đơn người khác (KB2 owned_count chỉ tăng).
        if self.order_ids:
            order_id = random.choice(self.order_ids)
            self._get(f"/api/orders/{order_id}", name="/api/orders/{id}")

    @task(2)
    def profile(self) -> None:
        self._get("/api/me")

    @task(1)
    def refresh(self) -> None:
        # Mô phỏng F5 trang (frontend khôi phục phiên bằng refresh cookie).
        self._refresh()

    @task(1)
    def relogin(self) -> None:
        # Chỉ có tác dụng khi --relogin-weight > 0: đăng xuất rồi đăng nhập lại, để lỗi gõ sai (--typo-rate)
        # rải đều suốt lượt chạy chứ không dồn vào lúc spawn. Task này luôn có trọng số 1 trong 14, nên quy
        # trọng số mong muốn w ra xác suất thực hiện p sao cho tần suất = w / (w + 13).
        weight = self.environment.parsed_options.relogin_weight
        if weight <= 0:
            return
        wanted = weight / (weight + _OTHER_TASK_WEIGHT)
        if random.random() >= min(1.0, wanted * (_OTHER_TASK_WEIGHT + 1)):
            return
        if self.token:
            self._logout()
        self._login()


@events.test_stop.add_listener
def _summary(environment, **_kwargs) -> None:
    stats = environment.stats.total
    print(
        f"\n[minishop] tổng {stats.num_requests} request, {stats.num_failures} lỗi, "
        f"{stats.total_rps:.1f} req/s trung bình. Đối chiếu 429/5xx trong nginx.json (docs/lab-setup.md §10)."
    )
