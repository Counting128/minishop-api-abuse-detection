"""Traffic hợp lệ cho mini shop (Locust, chạy trên Client VM) — hiệu chỉnh ngưỡng rate limit + module hành vi.

Mỗi user ảo đăng nhập bằng một tài khoản trong users.csv (seed.py sinh, gitignore) rồi cư xử như người mua
thật: xem sản phẩm, hồ sơ, danh sách đơn, mở chi tiết đơn CỦA CHÍNH MÌNH, thỉnh thoảng refresh.
Traffic sạch tuyệt đối không dò ID đơn người khác (là KB2) và không đăng nhập sai (là KB1), để mọi
sự kiện behavior / 429 xuất hiện khi chạy Locust đều là dương tính giả cần hiệu chỉnh.

Chạy (từ thư mục locust/, users.csv nằm cạnh file này):
    locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 5m --csv results/u50

Mọi user Locust đi ra từ CÙNG một IP (Client VM) nên chung một bucket limit_req của Nginx
(rate=50r/s burst=100). wait_time 1–5 s ≈ 0,33 req/s mỗi user → ~150 user mới chạm 50 r/s.

TODO(tuần 3, DPOP=on): ký proof bằng common.dpop.make_dpop_proof cho mọi request (kể cả login/refresh)
và đổi scheme "Bearer" -> "DPoP". Hiện chỉ chạy được khi DPOP=off.
"""

import csv
import itertools
import random
import threading
from pathlib import Path

import urllib3
from locust import HttpUser, between, events, task

# Cert tự ký của lab (deploy/gen-cert.sh): tắt kiểm cert và cảnh báo tương ứng.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USERS_CSV = Path(__file__).with_name("users.csv")


def _load_accounts() -> list[tuple[str, str]]:
    if not USERS_CSV.exists():
        raise SystemExit(f"Không thấy {USERS_CSV}: chạy seed.py trên App VM rồi chép users.csv sang (docs/lab-setup.md)")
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
        self.order_ids: list[int] = []
        self._login()
        self._load_my_orders()

    def on_stop(self) -> None:
        if self.token:
            self.client.post("/auth/logout", name="/auth/logout")

    # --- auth ---

    def _login(self) -> None:
        with self.client.post(
            "/auth/login",
            json={"username": self.username, "password": self.password},
            name="/auth/login",
            catch_response=True,
        ) as response:
            if response.status_code == 200:
                self.token = response.json()["access_token"]
            else:
                # users.csv lệch với DB (chưa seed lại?) — báo lỗi rõ thay vì sinh traffic đăng nhập sai.
                self.token = None
                response.failure(f"login {self.username} thất bại: {response.status_code}")

    def _refresh(self) -> bool:
        with self.client.post("/auth/refresh", name="/auth/refresh", catch_response=True) as response:
            if response.status_code == 200:
                self.token = response.json()["access_token"]
                return True
            response.success()  # 401 ở đây là hết phiên, xử lý bằng đăng nhập lại chứ không tính lỗi
            return False

    def _get(self, path: str, name: str | None = None, auth: bool = True):
        """GET như frontend: gắn Bearer; gặp 401 thì refresh một lần (hết phiên thì đăng nhập lại) rồi thử lại."""
        if auth and not self.token:
            self._login()
        headers = {"Authorization": f"Bearer {self.token}"} if auth and self.token else {}
        with self.client.get(path, headers=headers, name=name or path, catch_response=True) as response:
            expired = auth and response.status_code == 401
            if expired:
                # Access token hết hạn (ACCESS_TOKEN_TTL_S=300) là bình thường, không tính lỗi; refresh rồi thử lại.
                response.success()
        if expired:
            if not self._refresh():
                self._login()
            if self.token:
                response = self.client.get(path, headers={"Authorization": f"Bearer {self.token}"}, name=name or path)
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


@events.test_stop.add_listener
def _summary(environment, **_kwargs) -> None:
    stats = environment.stats.total
    print(
        f"\n[minishop] tổng {stats.num_requests} request, {stats.num_failures} lỗi, "
        f"{stats.total_rps:.1f} req/s trung bình. Đối chiếu 429/5xx trong nginx.json (docs/lab-setup.md §10)."
    )
