"""Tranh chấp refresh thật giữa nhiều tab, có đối chứng âm — chứng minh khóa liên tab (Web Locks) cần thiết.

Khi TOKEN_ROTATION=on, hai lệnh /auth/refresh song song mang CÙNG một cookie bị backend coi là tái sử dụng →
khai tử cả family (docs/token-design.md §9). Frontend chặn bằng navigator.locks (frontend/src/api/client.ts).

Cách tạo tranh chấp: giữ mỗi /auth/refresh 1 s ở tầng mạng trình duyệt rồi F5 3 tab cùng lúc (không giữ thì
các refresh không chồng nhau và test pass dù thiếu khóa — đã thử). Chạy 2 lượt, mỗi lượt một user mới:
  - Web Locks BẬT (code hiện tại)  → mọi refresh 200, phiên còn.
  - Web Locks TẮT (đối chứng âm)   → refresh sau bị 401, family bị khai tử.
Exit code 0 = cả hai lượt đúng kỳ vọng. Chỉ có nghĩa khi TOKEN_ROTATION=on.

    python backend/tests/e2e/run_ui_refresh_race.py [--base https://<IP>] [--browser chromium]
"""

import argparse
import asyncio
import sys
import uuid
from pathlib import Path

import httpx
from playwright.async_api import async_playwright

from run_e2e import REPO, read_env

PASSWORD = "Race!Strong#Pass123"
TABS = 3
HOLD_S = 1.0


async def trial(pw, base: str, browser_name: str, locks: bool) -> bool:
    username = "race_" + uuid.uuid4().hex[:8]
    r = httpx.post(base + "/auth/register", verify=False, json={
        "username": username, "password": PASSWORD, "full_name": "Race", "email": f"{username}@race.lab"})
    assert r.status_code == 201, r.text

    launch = {"channel": "chrome"} if browser_name == "chrome" else {}
    browser = await pw.chromium.launch(headless=True, **launch)
    ctx = await browser.new_context(ignore_https_errors=True)
    if not locks:
        await ctx.add_init_script("Object.defineProperty(navigator, 'locks', {value: undefined, configurable: true})")

    page = await ctx.new_page()
    await page.goto(base + "/login")
    await page.get_by_label("Tên đăng nhập").fill(username)
    await page.get_by_label("Mật khẩu").fill(PASSWORD)
    await page.get_by_role("button", name="Đăng nhập", exact=True).click()
    await page.get_by_role("button", name="Đăng xuất").wait_for()
    tabs = [page] + [await ctx.new_page() for _ in range(TABS - 1)]
    for t in tabs[1:]:
        await t.goto(base + "/orders")
        await t.get_by_role("button", name="Đăng xuất").wait_for()

    statuses: list[int] = []
    ctx.on("response", lambda resp: resp.url.endswith("/auth/refresh") and statuses.append(resp.status))

    async def hold(route):
        await asyncio.sleep(HOLD_S)
        await route.continue_()
    await ctx.route("**/auth/refresh", hold)
    await asyncio.gather(*(t.reload() for t in tabs))
    await asyncio.sleep(HOLD_S * TABS + 1)  # có khóa thì các refresh xếp hàng nối tiếp
    await ctx.unroute("**/auth/refresh")

    await page.reload()
    await asyncio.sleep(2)
    alive = await page.get_by_role("button", name="Đăng xuất").count() == 1
    print(f"Web Locks {'BẬT' if locks else 'TẮT'}: /auth/refresh={statuses} → phiên {'CÒN' if alive else 'BỊ KHAI TỬ'}")
    await browser.close()
    return alive


async def run(base: str, browser_name: str) -> bool:
    async with async_playwright() as pw:
        with_locks = await trial(pw, base, browser_name, locks=True)
        without_locks = await trial(pw, base, browser_name, locks=False)
    ok = with_locks and not without_locks
    print("KẾT LUẬN:", "Web Locks chặn được reuse do tranh chấp nhiều tab (đối chứng âm tái hiện được lỗi)" if ok
          else "KHÔNG đúng kỳ vọng — xem trạng thái từng lượt ở trên")
    return ok


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # console Windows mặc định cp1252
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env", type=Path, default=REPO / ".env", help="file .env (mặc định gốc repo)")
    parser.add_argument("--base", help="URL Nginx (mặc định PUBLIC_BASE_URL)")
    parser.add_argument("--browser", choices=["chrome", "chromium"], default="chrome")
    args = parser.parse_args()

    env = read_env(args.env)
    if env.get("TOKEN_ROTATION", "off").lower() != "on":
        print("Bỏ qua: TOKEN_ROTATION=off → không có rotation thì không có tái sử dụng để kiểm.")
        return 0
    base = (args.base or env["PUBLIC_BASE_URL"]).rstrip("/")
    return 0 if asyncio.run(run(base, args.browser)) else 1


if __name__ == "__main__":
    sys.exit(main())
