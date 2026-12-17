"""Test luồng UI bằng trình duyệt thật (Playwright, headless) qua Nginx — đọc cờ .env như run_e2e.py.

Click qua giao diện React (không gọi API tay) cho cả 4 role, kèm các kiểm phía bảo mật của SPA: scheme
Bearer/DPoP, token không nằm trong web storage, khóa DPoP không xuất được, 401 giữa phiên → refresh → gửi
lại, F5 giữ phiên, bị thu hồi phía server → về /login. Tranh chấp refresh giữa nhiều tab: run_ui_refresh_race.py.

Chạy trên Web Server (cần 127.0.0.1:8081), từ gốc repo, sau khi seed:
    pip install -r backend/tests/e2e/requirements-ui.txt
    python backend/tests/e2e/run_ui.py [--base https://<IP>] [--browser chromium]
Script tạo user `ui_*`, vài đơn và sản phẩm (xóa mềm); muốn dữ liệu sạch thì seed lại (--reset).
Exit code 0 = mọi kiểm tra PASS.
"""

import argparse
import re
import sys
import time
import uuid
from pathlib import Path

import httpx
from playwright.sync_api import expect, sync_playwright

from run_e2e import REPO, load_csv, read_env

PASSWORD = "Ui!Strong#Pass123"

results: list[tuple[bool, str, str]] = []
page_errors: list[str] = []
net: list[tuple] = []  # (tag, "req"|"resp", method, url, status, headers)
BASE = ""


def check(name, fn):
    """fn ném lỗi (expect/assert) = FAIL; chạy tiếp các bước sau."""
    try:
        fn()
        results.append((True, name, ""))
        print("PASS " + name)
    except Exception as e:  # noqa: BLE001
        msg = str(e).splitlines()[0][:200]
        results.append((False, name, msg))
        print(f"FAIL {name}  [{msg}]")


def new_page(ctx, tag):
    page = ctx.new_page()
    page.on("dialog", lambda d: d.accept())  # window.confirm của nút hủy/xóa/đổi role
    page.on("pageerror", lambda e: page_errors.append(f"{tag}: {e}"))
    page.on("request", lambda r: net.append((tag, "req", r.method, r.url, None, r.headers)))
    page.on("response", lambda r: net.append((tag, "resp", r.request.method, r.url, r.status, {})))
    return page


def refresh_statuses(tag, since):
    return [n[4] for n in net[since:] if n[0] == tag and n[1] == "resp" and n[3].endswith("/auth/refresh")]


def login_ui(page, username, password):
    page.goto(BASE + "/login")
    page.get_by_label("Tên đăng nhập").fill(username)
    page.get_by_label("Mật khẩu").fill(password)
    page.get_by_role("button", name="Đăng nhập", exact=True).click()
    logged_in(page)


def logged_in(page):
    expect(page.get_by_role("button", name="Đăng xuất")).to_be_visible(timeout=10000)


def anonymous(page):
    expect(page.locator("header").get_by_role("link", name="Đăng nhập")).to_be_visible(timeout=10000)


def nav(page, name):
    return page.locator("header nav").get_by_role("link", name=name)


def run(env: dict[str, str], browser_name: str, internal: str) -> None:
    dpop = env.get("DPOP", "off").lower() == "on"
    print("Profile:", " ".join(f"{k}={env.get(k)}" for k in
                                ["OBJECT_AUTHZ", "PROPERTY_AUTHZ", "TOKEN_ROTATION", "DPOP", "TRUST_ANY_XFF"]))
    customers = load_csv(REPO / "locust/users.csv")
    staff = {r["username"]: r for r in load_csv(REPO / "locust/staff_users.csv")}
    uname = "ui_" + uuid.uuid4().hex[:8]
    uid = [None]  # admin_flow đọc từ bảng Người dùng

    with sync_playwright() as pw:
        if browser_name == "chrome":
            browser = pw.chromium.launch(channel="chrome", headless=True)
        else:
            browser = pw.chromium.launch(headless=True)

        def mk():
            return browser.new_context(ignore_https_errors=True)  # cert lab tự ký

        # ===== Customer mới: đăng ký → mua → refresh → hồ sơ → hủy đơn =====
        ctx = mk()
        page = new_page(ctx, "cust")

        def register():
            page.goto(BASE + "/register")
            page.get_by_label("Tên đăng nhập").fill(uname)
            page.get_by_label("Mật khẩu (tối thiểu 8 ký tự)").fill(PASSWORD)
            page.get_by_label("Họ tên").fill("UI Tester")
            page.get_by_label("Email").fill(f"{uname}@ui.lab")
            page.get_by_role("button", name="Đăng ký", exact=True).click()
            expect(page).to_have_url(re.compile(r"/login$"))
            expect(page.get_by_text("Đăng ký thành công")).to_be_visible()
        check("đăng ký → về /login + thông báo", register)

        def login_customer():
            login_ui(page, uname, PASSWORD)
            expect(nav(page, "Đơn của tôi")).to_be_visible()
            expect(nav(page, "Xử lý đơn")).to_have_count(0)
            expect(nav(page, "Người dùng")).to_have_count(0)
            expect(page.locator("header .role-badge")).to_have_text("Khách hàng")
        check("login customer → menu đúng role", login_customer)

        def auth_scheme():
            reqs = [n for n in net if n[0] == "cust" and n[1] == "req" and n[3].endswith("/api/me")]
            assert reqs, "không thấy request /api/me"
            h = reqs[-1][5]
            want = "DPoP " if dpop else "Bearer "
            assert h.get("authorization", "").startswith(want), h.get("authorization", "")[:12]
            if dpop:
                assert h.get("dpop"), "thiếu header DPoP"
        check(f"request API dùng {'DPoP + proof' if dpop else 'Bearer'} theo token_type", auth_scheme)

        def storage_clean():
            dump = page.evaluate("JSON.stringify(localStorage) + JSON.stringify(sessionStorage)")
            assert "eyJ" not in dump, "token nằm trong web storage"
            assert "refresh_token" not in page.evaluate("document.cookie"), "refresh cookie đọc được từ JS"
        check("token không nằm trong localStorage/sessionStorage; refresh cookie HttpOnly", storage_clean)

        def key_non_extractable():
            res = page.evaluate("""() => new Promise((ok, bad) => {
                const r = indexedDB.open('minishop'); r.onerror = () => bad(r.error);
                r.onsuccess = () => { const g = r.result.transaction('keys').objectStore('keys').get('dpop');
                  g.onsuccess = () => ok(g.result ? g.result.privateKey.extractable : 'missing'); };
            })""")
            assert res is False, res
        check("khóa DPoP trong IndexedDB, privateKey.extractable = false", key_non_extractable)

        def place_order():
            page.goto(BASE + "/products")
            add = page.get_by_role("button", name="Thêm vào giỏ")
            add.nth(0).click()
            add.nth(1).click()
            page.get_by_label("Địa chỉ giao hàng").fill("123 Đường UI")
            page.get_by_role("button", name="Đặt hàng").click()
            expect(page).to_have_url(re.compile(r"/orders$"))
            expect(page.get_by_role("button", name="Hủy đơn")).to_have_count(1)
        check("thêm giỏ → đặt hàng → sang Đơn của tôi, có đơn pending", place_order)

        def mid_session_401():
            # Access token sống ACCESS_TOKEN_TTL_S (vài phút): giả lập hết hạn bằng cách trả 401 cho 1 request.
            sent, fired = [], [False]

            def handler(route):
                sent.append(route.request.headers.get("dpop") or route.request.headers.get("authorization"))
                if not fired[0]:
                    fired[0] = True
                    route.fulfill(status=401, content_type="application/json", body='{"detail":"expired"}')
                else:
                    route.continue_()
            page.route("**/api/me/orders", handler)
            mark = len(net)
            nav(page, "Sản phẩm").click()
            nav(page, "Đơn của tôi").click()
            expect(page.get_by_role("button", name="Hủy đơn")).to_have_count(1)
            page.unroute("**/api/me/orders")
            assert refresh_statuses("cust", mark) == [200], refresh_statuses("cust", mark)
            assert len(sent) == 2 and sent[0] != sent[1], "lần gửi lại không có proof/token mới"
            logged_in(page)
        check("401 giữa phiên → refresh đúng 1 lần → gửi lại (proof/token mới)", mid_session_401)

        def f5_keeps_session():
            mark = len(net)
            page.reload()
            logged_in(page)
            expect(page.get_by_role("button", name="Hủy đơn")).to_have_count(1)
            assert refresh_statuses("cust", mark) == [200], refresh_statuses("cust", mark)
        check("F5 giữ phiên (1 lần refresh; khóa DPoP lấy lại từ IndexedDB)", f5_keeps_session)

        def multi_tab():
            # Chỉ kiểm phiên sống qua nhiều tab; tranh chấp refresh THẬT (có đối chứng) ở run_ui_refresh_race.py.
            tabs = [page] + [new_page(ctx, "cust") for _ in range(2)]
            for t in tabs[1:]:
                t.goto(BASE + "/orders")
                logged_in(t)
            for t in tabs:
                t.reload()
                logged_in(t)
            for t in tabs[1:]:
                t.close()
        check("3 tab cùng phiên, F5 từng tab → vẫn đăng nhập", multi_tab)

        def edit_profile():
            page.locator("header .user").get_by_role("link").first.click()
            expect(page).to_have_url(re.compile(r"/profile$"))
            page.get_by_label("Họ tên").fill("UI Tester Đổi")
            page.get_by_role("button", name="Lưu").click()
            expect(page.get_by_text("Đã lưu.")).to_be_visible()
            expect(page.locator("header .user")).to_contain_text("UI Tester Đổi")
        check("sửa hồ sơ → lưu + header cập nhật", edit_profile)

        def forbidden_pages():
            for path in ("/admin/users", "/staff/orders", "/manage/products"):
                page.goto(BASE + path)
                expect(page.get_by_text("Bạn không có quyền xem trang này.")).to_be_visible()
        check("customer vào trang staff/manager/admin → báo không có quyền", forbidden_pages)

        def cancel_order():
            page.goto(BASE + "/orders")
            page.get_by_role("button", name="Hủy đơn").first.click()
            expect(page.get_by_role("button", name="Hủy đơn")).to_have_count(0)
        check("hủy đơn pending (có hộp xác nhận)", cancel_order)

        # ===== Admin =====
        actx = mk()
        apage = new_page(actx, "admin")

        def admin_flow():
            login_ui(apage, "admin", staff["admin"]["password"])
            expect(nav(apage, "Người dùng")).to_be_visible()
            apage.goto(BASE + "/admin/users")
            row = apage.locator("tr", has_text=uname)
            expect(row).to_have_count(1)
            uid[0] = int(row.locator("td").first.inner_text())
            select = apage.get_by_label(f"Role của {uname}")
            mark = len(net)
            select.select_option("staff")
            expect(select).to_have_value("staff")
            assert any(n[1] == "resp" and n[3].endswith("/role") and n[4] == 200 for n in net[mark:]), \
                "PATCH role không 200"
            expect(apage.get_by_label("Role của admin")).to_be_disabled()
        check("admin: đổi role qua UI (có xác nhận); không tự đổi role mình", admin_flow)

        def promoted_sees_staff_menu():
            c2 = mk()
            p2 = new_page(c2, "promoted")
            login_ui(p2, uname, PASSWORD)
            expect(nav(p2, "Xử lý đơn")).to_be_visible()
            expect(nav(p2, "Đơn của tôi")).to_have_count(0)
            c2.close()
            select = apage.get_by_label(f"Role của {uname}")
            select.select_option("customer")
            expect(select).to_have_value("customer")
        check("user được nâng staff → đăng nhập thấy menu Xử lý đơn (rồi hạ lại)", promoted_sees_staff_menu)
        actx.close()

        def revoked_redirects():
            # Như active response của Wazuh: thu hồi theo user_id qua cổng internal, trình duyệt không biết.
            r = httpx.post(internal + "/internal/revoke", json={"user_id": uid[0]},
                           headers={"X-Internal-Key": env["INTERNAL_API_KEY"]})
            assert r.status_code == 200, r.text
            time.sleep(1.1)  # watermark revoke_after tính theo giây
            nav(page, "Sản phẩm").click()
            nav(page, "Đơn của tôi").click()
            expect(page).to_have_url(re.compile(r"/login$"), timeout=10000)
            anonymous(page)
        check("bị thu hồi phía server → thao tác kế tiếp đưa về /login", revoked_redirects)
        ctx.close()

        # ===== Đăng xuất =====
        lctx = mk()
        lpage = new_page(lctx, "logout")

        def logout_flow():
            login_ui(lpage, customers[0]["username"], customers[0]["password"])
            old = next(c["value"] for c in lctx.cookies() if c["name"] == "refresh_token")
            lpage.get_by_role("button", name="Đăng xuất").click()
            anonymous(lpage)
            assert not [c for c in lctx.cookies() if c["name"] == "refresh_token"], "cookie còn sau logout"
            lpage.reload()
            anonymous(lpage)
            if not dpop:  # DPOP=on: refresh từ ngoài trình duyệt vốn 401 vì khác khóa, kiểm không có nghĩa
                r = httpx.post(BASE + "/auth/refresh", headers={"Cookie": f"refresh_token={old}"}, verify=False)
                assert r.status_code == 401, f"refresh cũ sau logout: {r.status_code}"
        check("đăng xuất → xóa cookie, F5 vẫn ẩn danh, family bị thu hồi phía server", logout_flow)
        lctx.close()

        # ===== KB3a: quảng cáo độc hại trộm token + bấm × exfil sang collector =====
        kctx = mk()
        # Chặn collector ngay trong trình duyệt test: không phụ thuộc Kali có bật kb3a_collector.py hay không (không
        # chặn thì tab mới thành chrome-error:// khi collector tắt), và token test không rời khỏi máy chạy test.
        kctx.route("**/uu-dai**", lambda route: route.fulfill(status=200, content_type="text/html", body="collector stub"))
        kpage = new_page(kctx, "kb3a")

        def kb3a_flow():
            login_ui(kpage, customers[0]["username"], customers[0]["password"])
            # Link chiến dịch ?kb3a; chờ GET /api/me để SDK độc hại hook được access token.
            with kpage.expect_response(lambda r: r.url.endswith("/api/me") and r.status == 200):
                kpage.goto(BASE + "/products?kb3a=1")
            expect(kpage.locator(".kb3a-overlay")).to_be_visible(timeout=10000)
            # Bấm × trông như đóng nhưng mở TAB MỚI sang collector kèm token trộm được trên ?t=.
            with kpage.expect_popup() as pop:
                kpage.locator(".kb3a-ad-close").click()
            assert "/uu-dai" in pop.value.url and "t=" in pop.value.url, pop.value.url
        check("KB3a: pop-up ?kb3a bật, bấm × mở tab exfil token qua ?t=", kb3a_flow)
        kctx.close()

        # ===== Staff =====
        sctx = mk()
        spage = new_page(sctx, "staff")

        def staff_flow():
            login_ui(spage, "staff1", staff["staff1"]["password"])
            expect(spage).to_have_url(re.compile(r"/staff/orders$"))
            expect(nav(spage, "Xử lý đơn")).to_be_visible()
            expect(nav(spage, "Quản lý sản phẩm")).to_have_count(0)
            expect(nav(spage, "Đơn của tôi")).to_have_count(0)
            # Seed chỉ tạo đơn paid (seed.py) → lọc paid rồi "Đánh dấu đã giao".
            spage.get_by_label("Trạng thái").select_option("paid")
            button = spage.get_by_role("button", name="Đánh dấu đã giao").first
            expect(button).to_be_visible()
            mark = len(net)
            button.click()
            spage.wait_for_timeout(800)
            st = [n[4] for n in net[mark:] if n[1] == "resp" and n[3].endswith("/status")]
            assert st == [200], st
            expect(spage.locator("p.error")).to_have_count(0)
        check("staff: về /staff/orders, menu đúng, chuyển trạng thái 1 đơn", staff_flow)
        sctx.close()

        # ===== Manager =====
        mctx = mk()
        mpage = new_page(mctx, "manager")
        pname = "UI SP " + uuid.uuid4().hex[:6]

        def manager_flow():
            login_ui(mpage, "manager", staff["manager"]["password"])
            expect(nav(mpage, "Quản lý sản phẩm")).to_be_visible()
            expect(nav(mpage, "Người dùng")).to_have_count(0)
            mpage.goto(BASE + "/manage/products")
            mpage.get_by_placeholder("Tên").first.fill(pname)
            mpage.get_by_placeholder("Giá (VND)").first.fill("50000")
            mpage.get_by_role("button", name="Thêm", exact=True).click()
            row = mpage.locator("tr", has_text=pname)
            expect(row).to_have_count(1)
            row.get_by_role("button", name="Sửa").click()
            edit = mpage.locator("tr").filter(has=mpage.get_by_role("button", name="Lưu"))
            edit.get_by_placeholder("Tên").fill(pname + " v2")
            edit.get_by_role("button", name="Lưu").click()
            row2 = mpage.locator("tr", has_text=pname + " v2")
            expect(row2).to_have_count(1)
            row2.get_by_role("button", name="Xóa").click()
            expect(mpage.locator("tr", has_text=pname)).to_have_count(0)
            mpage.goto(BASE + "/products")
            expect(mpage.get_by_role("heading", name="Sản phẩm", exact=True)).to_be_visible()
            expect(mpage.get_by_text(pname)).to_have_count(0)
        check("manager: thêm → sửa → xóa sản phẩm, trang công khai không còn", manager_flow)
        mctx.close()

        # ===== Ẩn danh =====
        nctx = mk()
        npage = new_page(nctx, "anon")

        def anon_flow():
            npage.goto(BASE + "/orders")
            expect(npage).to_have_url(re.compile(r"/login$"))
            npage.goto(BASE + "/products")
            expect(npage.get_by_role("button", name="Thêm vào giỏ")).to_have_count(0)
            expect(npage.get_by_text("để đặt hàng")).to_be_visible()
        check("ẩn danh: trang cần đăng nhập → /login; xem sản phẩm không có giỏ", anon_flow)
        nctx.close()
        browser.close()

    def no_token_in_url():
        assert not [n for n in net if "access_token=" in n[3]]
    check("không URL nào chứa access_token", no_token_in_url)

    def no_page_errors():
        assert not page_errors, page_errors[:3]
    check("không có lỗi JS chưa bắt (pageerror)", no_page_errors)


def main() -> int:
    global BASE
    sys.stdout.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env", type=Path, default=REPO / ".env", help="file .env (mặc định gốc repo)")
    parser.add_argument("--base", help="URL Nginx (mặc định PUBLIC_BASE_URL)")
    parser.add_argument("--internal", default="http://127.0.0.1:8081", help="URL cổng internal")
    parser.add_argument("--browser", choices=["chrome", "chromium"], default="chrome",
                        help="chrome = Chrome cài sẵn; chromium = bản của Playwright (playwright install chromium)")
    args = parser.parse_args()

    env = read_env(args.env)
    BASE = (args.base or env["PUBLIC_BASE_URL"]).rstrip("/")
    run(env, args.browser, args.internal.rstrip("/"))

    failed = [r for r in results if not r[0]]
    print(f"\n==== UI {len(results) - len(failed)}/{len(results)} PASS ====")
    for _, name, detail in failed:
        print("  FAIL:", name, detail)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
