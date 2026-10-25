"""E2E toàn stack qua Nginx — đọc cờ trong .env để tự tính kết quả mong đợi (Before / KB3b / After).

Khác unit test: bắn request thật vào stack đang chạy (Nginx → API → Postgres/Redis), kiểm cả Nginx
(SPA, /kb3a/, realip), cổng internal 8081 và file log trên host. Tên file KHÔNG có tiền tố test_ nên
`pytest` mặc định không gom (cần stack đang chạy).

Chạy trên **Web Server** (cần 127.0.0.1:8081 và thư mục log), từ gốc repo, sau khi seed:
    python backend/tests/e2e/run_e2e.py
    python backend/tests/e2e/run_e2e.py --base https://192.168.50.30 --log-dir /var/log/minishop
Phụ thuộc: httpx + PyJWT + cryptography (`pip install -r backend/requirements-dev.txt` trong venv).

Đổi profile: sửa cờ trong .env → `up -d --force-recreate nginx api` → chạy lại script.
Script tạo thêm user `e2e_*` và vài đơn hàng; muốn dữ liệu sạch cho Locust/kịch bản thì seed lại (--reset).
Exit code 0 = mọi kiểm tra PASS.
"""

import argparse
import csv
import json
import sys
import time
import uuid
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from common.dpop import DPoPKey  # noqa: E402

FLAG_NAMES = ["OBJECT_AUTHZ", "PROPERTY_AUTHZ", "TOKEN_ROTATION", "DPOP", "BEHAVIOR_MODULE",
              "TRUST_ANY_XFF", "TOKEN_IN_URL"]
PASSWORD = "E2e!Strong#Pass123"

http = httpx.Client(verify=False, timeout=15)  # cert lab tự ký
results: list[tuple[bool, str, str]] = []
BASE = ""
INTERNAL = ""
LOG_DIR = Path()


def read_env(path: Path) -> dict[str, str]:
    env = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def check(name, ok, detail=""):
    results.append((bool(ok), name, str(detail)))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))


def load_csv(path: Path) -> list[dict]:
    rows = [l for l in path.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    return list(csv.DictReader(rows))


def register(username: str) -> httpx.Response:
    return http.post(BASE + "/auth/register", json={"username": username, "password": PASSWORD,
                                                    "full_name": "E2E", "email": f"{username}@e2e.lab"})


class Session:
    """Một user: giữ access token, refresh cookie và khóa DPoP. Login/refresh LUÔN kèm proof như frontend
    (DPOP=off thì server bỏ qua); request API kèm proof khi token_type là DPoP."""

    def __init__(self, username, password, key=None):
        self.username, self.password = username, password
        self.key = key or DPoPKey.generate()
        self.token = None
        self.token_type = "Bearer"
        self.refresh = None

    def proof(self, method, path, ath=None):
        return self.key.make_proof(method, BASE + path, access_token=ath)

    def _take(self, r):
        body = r.json()
        self.token, self.token_type = body["access_token"], body["token_type"]
        # Gửi cookie bằng header tay: cookiejar đổi host "localhost" thành "localhost.local".
        if r.cookies.get("refresh_token"):
            self.refresh = r.cookies.get("refresh_token")

    def login(self):
        r = http.post(BASE + "/auth/login", json={"username": self.username, "password": self.password},
                      headers={"DPoP": self.proof("POST", "/auth/login")})
        if r.status_code == 200:
            self._take(r)
        return r

    def do_refresh(self, cookie=None):
        r = http.post(BASE + "/auth/refresh", headers={"DPoP": self.proof("POST", "/auth/refresh"),
                                                     "Cookie": f"refresh_token={cookie or self.refresh}"})
        if r.status_code == 200:
            self._take(r)
        return r

    def req(self, method, path, token=None, scheme=None, with_proof=True, extra_headers=None, **kw):
        token = token or self.token
        scheme = scheme or self.token_type
        h = {"Authorization": f"{scheme} {token}"}
        if scheme == "DPoP" and with_proof:
            h["DPoP"] = self.proof(method, path.split("?")[0], ath=token)
        h.update(extra_headers or {})
        return http.request(method, BASE + path, headers=h, **kw)


def last_log(name, pred):
    for line in reversed((LOG_DIR / name).read_text(encoding="utf-8").splitlines()):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if pred(rec):
            return rec
    return None


def run(env: dict[str, str]) -> None:
    flags = {k: env.get(k, "off").lower() == "on" for k in FLAG_NAMES}
    print("Profile:", " ".join(f"{k}={'on' if v else 'off'}" for k, v in flags.items()))
    customers = load_csv(REPO / "locust/users.csv")
    staff = {r["username"]: r for r in load_csv(REPO / "locust/staff_users.csv")}

    # --- Hạ tầng / Nginx ---
    check("health 200", http.get(BASE + "/health").status_code == 200)
    r = http.get(BASE + "/")
    check("SPA / trả HTML", r.status_code == 200 and "<div" in r.text)
    check("SPA fallback đường dẫn sâu", http.get(BASE + "/some/deep/route").status_code == 200)
    r = http.get(BASE + "/kb3a/")
    check("/kb3a/ phục vụ", r.status_code == 200)
    ref = r.headers.get("referrer-policy", "")
    check("/kb3a/ Referrer-Policy theo TOKEN_IN_URL",
          (ref == "unsafe-url") if flags["TOKEN_IN_URL"] else (ref != "unsafe-url"), ref)
    r = http.get(BASE + "/api/products")
    products = r.json()
    check("GET /api/products công khai", r.status_code == 200 and len(products) > 0)

    # --- Đăng ký ---
    uname = "e2e_" + uuid.uuid4().hex[:8]
    r = http.post(BASE + "/auth/register", json={"username": uname, "password": PASSWORD, "role": "admin"})
    check("register kèm role → 422 (schema nghiêm)", r.status_code == 422, r.status_code)
    r = register(uname)
    check("register → 201 customer", r.status_code == 201 and r.json().get("role") == "customer", r.text[:200])

    # --- Login ---
    A = Session(customers[0]["username"], customers[0]["password"])
    B = Session(customers[1]["username"], customers[1]["password"])
    check("login sai mật khẩu → 401", Session(A.username, "sai-mat-khau").login().status_code == 401)
    if flags["DPOP"]:
        r = http.post(BASE + "/auth/login", json={"username": A.username, "password": A.password})
        check("DPOP=on: login thiếu proof → 4xx", 400 <= r.status_code < 500, r.status_code)
    r = A.login()
    check("login A → 200", r.status_code == 200, r.text[:200])
    check("token_type đúng theo DPOP", A.token_type == ("DPoP" if flags["DPOP"] else "Bearer"), A.token_type)
    check("login B → 200", B.login().status_code == 200)

    r = A.req("GET", "/api/me")
    check("GET /api/me", r.status_code == 200 and r.json()["username"] == A.username)
    a_orders = A.req("GET", "/api/me/orders").json()
    b_orders = B.req("GET", "/api/me/orders").json()
    check("GET /api/me/orders chỉ đơn của mình",
          len(b_orders) > 0 and not ({o["id"] for o in a_orders} & {o["id"] for o in b_orders}))
    b_oid = b_orders[0]["id"]

    # --- KB2: BOLA ---
    exp = 404 if flags["OBJECT_AUTHZ"] else 200
    r = A.req("GET", f"/api/orders/{b_oid}")
    check(f"KB2 A đọc đơn của B → {exp}", r.status_code == exp, r.status_code)
    check("KB2 chủ đơn đọc đơn mình → 200", B.req("GET", f"/api/orders/{b_oid}").status_code == 200)
    r = A.req("GET", f"/api/orders/{b_oid}/invoice")
    check("KB2 variant invoice không kiểm quyền → 200 (cả 2 trạng thái)", r.status_code == 200, r.status_code)
    check("đơn không tồn tại → 404", A.req("GET", "/api/orders/99999999").status_code == 404)
    check("không token → 401", http.get(BASE + "/api/me").status_code == 401)

    # --- Ma trận role (docs/authz.md §16.3) ---
    S = Session("staff1", staff["staff1"]["password"])
    M = Session("manager", staff["manager"]["password"])
    AD = Session("admin", staff["admin"]["password"])
    for s in (S, M, AD):
        check(f"login {s.username}", s.login().status_code == 200)
    check("customer GET /api/orders → 403", A.req("GET", "/api/orders").status_code == 403)
    check("staff GET /api/orders → 200", S.req("GET", "/api/orders").status_code == 200)
    check("staff đọc đơn bất kỳ → 200", S.req("GET", f"/api/orders/{b_oid}").status_code == 200)
    new_product = {"name": "E2E product", "price": 12345}
    check("customer POST product → 403", A.req("POST", "/api/products", json=new_product).status_code == 403)
    check("staff POST product → 403", S.req("POST", "/api/products", json=new_product).status_code == 403)
    r = M.req("POST", "/api/products", json=new_product)
    check("manager POST product → 201", r.status_code == 201, r.text[:200])
    pid = r.json()["id"]
    check("manager PUT product → 200",
          M.req("PUT", f"/api/products/{pid}", json={"name": "E2E product 2", "price": 23456}).status_code == 200)
    check("manager DELETE product → 204", M.req("DELETE", f"/api/products/{pid}").status_code == 204)
    check("sản phẩm xóa mềm không còn trong list",
          pid not in {p["id"] for p in http.get(BASE + "/api/products").json()})
    check("staff GET admin/users → 403", S.req("GET", "/api/admin/users").status_code == 403)
    check("manager GET admin/users → 403", M.req("GET", "/api/admin/users").status_code == 403)
    check("admin GET admin/users → 200", AD.req("GET", "/api/admin/users").status_code == 200)

    # --- Đơn hàng: tạo / hủy / trạng thái (§16.5) ---
    p0 = products[0]
    order_body = {"items": [{"product_id": p0["id"], "quantity": 2}], "shipping_address": "1 E2E st"}
    r = A.req("POST", "/api/orders", json=order_body)
    check("customer tạo đơn → 201", r.status_code == 201, r.text[:200])
    o = r.json()
    total = o.get("total") or o.get("total_amount")
    check("tổng tiền do server tính", float(total) == float(p0["price"]) * 2, f"{total} vs {p0['price']}")
    r = A.req("POST", "/api/orders", json={"items": [{"product_id": p0["id"], "quantity": 1, "price": 1}],
                                           "shipping_address": "x"})
    check("tạo đơn kèm price → 422", r.status_code == 422, r.status_code)
    check("staff tạo đơn → 403", S.req("POST", "/api/orders", json=order_body).status_code == 403)
    check("B hủy đơn của A → 404", B.req("POST", f"/api/orders/{o['id']}/cancel").status_code == 404)
    check("A hủy đơn pending → 200", A.req("POST", f"/api/orders/{o['id']}/cancel").status_code == 200)
    o2 = A.req("POST", "/api/orders", json=order_body).json()
    status_url = f"/api/orders/{o2['id']}/status"
    check("staff đổi trạng thái → paid", S.req("PATCH", status_url, json={"status": "paid"}).status_code == 200)
    check("A hủy đơn đã paid → 4xx", 400 <= A.req("POST", f"/api/orders/{o2['id']}/cancel").status_code < 500)
    check("staff → shipped", S.req("PATCH", status_url, json={"status": "shipped"}).status_code == 200)
    check("trạng thái lùi shipped→paid → 4xx",
          400 <= S.req("PATCH", status_url, json={"status": "paid"}).status_code < 500)
    check("customer đổi trạng thái → 403", A.req("PATCH", status_url, json={"status": "paid"}).status_code == 403)

    # --- KB4: mass assignment (docs/authz.md §16.6) ---
    E = Session(uname, PASSWORD)
    E.login()
    r = E.req("PATCH", "/api/me", json={"full_name": "E2E Đổi tên"})
    check("PATCH /api/me full_name → 200", r.status_code == 200 and r.json()["full_name"] == "E2E Đổi tên")
    r = E.req("PATCH", "/api/me", json={"role": "admin"})
    if flags["PROPERTY_AUTHZ"]:
        check("KB4 After: PATCH role → 4xx", 400 <= r.status_code < 500, r.status_code)
        check("KB4 After: vẫn không vào được admin", E.req("GET", "/api/admin/users").status_code == 403)
    else:
        check("KB4 Before: PATCH role → 200", r.status_code == 200, r.text[:200])
        check("KB4 Before: leo quyền → admin/users 200", E.req("GET", "/api/admin/users").status_code == 200)
    eid = next(u["id"] for u in AD.req("GET", "/api/admin/users").json() if u["username"] == uname)
    check("admin đổi role hợp lệ → 200",
          AD.req("PATCH", f"/api/admin/users/{eid}/role", json={"role": "customer"}).status_code == 200)
    check("admin hạ quyền → admin/users 403 ngay (role đọc từ DB)",
          E.req("GET", "/api/admin/users").status_code == 403)

    # --- KB3a: token qua URL ---
    r = http.get(BASE + f"/api/me?access_token={A.token}")
    exp = 200 if (flags["TOKEN_IN_URL"] and not flags["DPOP"]) else 401
    check(f"KB3a ?access_token= → {exp}", r.status_code == exp, r.status_code)

    # --- DPoP (RFC 9449) ---
    if flags["DPOP"]:
        check("DPoP token dùng như Bearer → 401", A.req("GET", "/api/me", scheme="Bearer").status_code == 401)
        check("DPoP thiếu proof → 401", A.req("GET", "/api/me", with_proof=False).status_code == 401)
        thief = Session("thief", "x")
        check("token bị cắp + khóa khác → 401",
              thief.req("GET", "/api/me", token=A.token, scheme="DPoP").status_code == 401)
        h = {"Authorization": f"DPoP {A.token}", "DPoP": A.proof("GET", "/api/me", ath=A.token)}
        r1, r2 = http.get(BASE + "/api/me", headers=h), http.get(BASE + "/api/me", headers=h)
        check("proof hợp lệ → 200, replay cùng jti → 401", r1.status_code == 200 and r2.status_code == 401,
              f"{r1.status_code},{r2.status_code}")
        h = {"Authorization": f"DPoP {A.token}", "DPoP": A.proof("GET", "/api/products", ath=A.token)}
        check("proof sai htu → 401", http.get(BASE + "/api/me", headers=h).status_code == 401)
        r = Session("thief", "x").do_refresh(cookie=A.refresh)
        check("refresh token bị cắp + khóa khác → 401", r.status_code == 401, r.status_code)

    # --- KB3b: refresh / rotation ---
    R = Session(customers[2]["username"], customers[2]["password"])
    R.login()
    old = R.refresh
    r = R.do_refresh()
    check("refresh → 200", r.status_code == 200, r.text[:200])
    new = R.refresh
    check("token mới dùng được", R.req("GET", "/api/me").status_code == 200)
    if flags["TOKEN_ROTATION"]:
        check("rotation: cookie đã đổi", new != old)
        r = R.do_refresh(cookie=old)
        check("KB3b reuse refresh cũ → 401", r.status_code == 401, r.status_code)
        check("reuse → family bị khai tử (refresh mới cũng 401)", R.do_refresh(cookie=new).status_code == 401)
        check("reuse → access token của family bị thu hồi", R.req("GET", "/api/me").status_code == 401)
        rec = last_log("app.json", lambda x: x.get("event_type") == "refresh_reuse")
        check("log refresh_reuse có family_id", rec is not None and rec.get("family_id"), rec)
    else:
        r = R.do_refresh(cookie=old)
        check("KB3b Before: refresh cũ dùng lại được → 200", r.status_code == 200, r.status_code)

    # --- Logout ---
    L = Session(customers[3]["username"], customers[3]["password"])
    L.login()
    r = L.req("POST", "/auth/logout", extra_headers={"Cookie": f"refresh_token={L.refresh}"})
    check("logout → 204", r.status_code == 204, r.status_code)
    check("refresh sau logout → 401", L.do_refresh().status_code == 401)

    # --- XFF / realip ---
    r = http.get(BASE + "/api/products", headers={"X-Forwarded-For": "6.6.6.6"})
    rid = r.headers.get("x-request-id")
    time.sleep(0.5)
    rec = last_log("app.json", lambda x: x.get("log_type") == "request" and x.get("path") == "/api/products"
                   and (rid is None or x.get("request_id") == rid))
    ip = rec and rec.get("src_ip")
    if flags["TRUST_ANY_XFF"]:
        check("XFF Before: src_ip bị giả = 6.6.6.6", ip == "6.6.6.6", ip)
    else:
        check("XFF After: src_ip không bị giả", ip and ip != "6.6.6.6", ip)

    # --- Internal 8081 (docs/token-design.md §7) ---
    key = env["INTERNAL_API_KEY"]
    check("internal không key → 401/403",
          httpx.post(INTERNAL + "/internal/lock", json={"user_id": 1}).status_code in (401, 403))
    check("internal key sai → 401/403", httpx.post(INTERNAL + "/internal/lock", json={"user_id": 1},
                                                    headers={"X-Internal-Key": "sai"}).status_code in (401, 403))
    # User mới mỗi lần chạy: lock của lượt trước không ảnh hưởng lượt sau.
    xname = "e2e_lock_" + uuid.uuid4().hex[:8]
    register(xname)
    X = Session(xname, PASSWORD)
    check("login user cho test internal", X.login().status_code == 200)
    xid = X.req("GET", "/api/me").json()["id"]
    r = httpx.post(INTERNAL + "/internal/revoke", json={"user_id": xid}, headers={"X-Internal-Key": key})
    check("internal revoke user → 200", r.status_code == 200, r.text[:200])
    time.sleep(1.1)  # watermark revoke_after tính theo giây
    check("token cũ sau revoke → 401", X.req("GET", "/api/me").status_code == 401)
    check("refresh sau revoke → 401", X.do_refresh().status_code == 401)
    r = httpx.post(INTERNAL + "/internal/lock", json={"user_id": xid, "seconds": 30},
                   headers={"X-Internal-Key": key})
    check("internal lock → 200", r.status_code == 200, r.text[:200])
    check("login khi bị khóa → 401", X.login().status_code == 401)
    rec = last_log("app.json", lambda x: x.get("action") == "login" and x.get("username") == xname)
    check("log login_result=locked", rec and rec.get("login_result") == "locked", rec)
    r = http.post(BASE + "/internal/lock", json={"user_id": xid}, headers={"X-Internal-Key": key})
    check("internal không lộ qua Nginx", "locked" not in r.text and "application/json" not in
          r.headers.get("content-type", ""), f"{r.status_code} {r.text[:80]}")

    # --- Log không lộ bí mật (CLAUDE.md §6) ---
    app_log = (LOG_DIR / "app.json").read_text(encoding="utf-8")
    nginx_log = (LOG_DIR / "nginx.json").read_text(encoding="utf-8")
    secrets = {"access token A": A.token, "refresh A": A.refresh, "password A": A.password, "password e2e": PASSWORD}
    leaked = [n for n, s in secrets.items() if s and (s in app_log or s in nginx_log)]
    check("log không chứa token/mật khẩu", not leaked, leaked)
    bad = 0
    for line in app_log.splitlines()[-300:] + nginx_log.splitlines()[-300:]:
        try:
            rec = json.loads(line)
            ts = rec["timestamp"]
            assert ts.endswith("Z") or ts.endswith("+00:00")
        except Exception:
            bad += 1
    check("log: mỗi dòng JSON hợp lệ, timestamp UTC", bad == 0, bad)


def main() -> int:
    global BASE, INTERNAL, LOG_DIR
    sys.stdout.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252, không in được tiếng Việt
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env", type=Path, default=REPO / ".env", help="file .env (mặc định gốc repo)")
    parser.add_argument("--base", help="URL Nginx (mặc định PUBLIC_BASE_URL)")
    parser.add_argument("--internal", default="http://127.0.0.1:8081", help="URL cổng internal")
    parser.add_argument("--log-dir", type=Path, help="thư mục log trên host (mặc định LOG_HOST_DIR)")
    args = parser.parse_args()

    env = read_env(args.env)
    BASE = (args.base or env["PUBLIC_BASE_URL"]).rstrip("/")
    INTERNAL = args.internal.rstrip("/")
    LOG_DIR = args.log_dir or Path(env.get("LOG_HOST_DIR", "/var/log/minishop"))

    run(env)
    failed = [r for r in results if not r[0]]
    print(f"\n==== {len(results) - len(failed)}/{len(results)} PASS ====")
    for _, name, detail in failed:
        print("  FAIL:", name, detail)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
