# Báo cáo tuần 3

> **Đây là báo cáo sống của tuần 3.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Đầu tuần file này là **kế hoạch**; cập nhật dần trạng thái từng mục trong tuần.

## 1. Mục tiêu tuần

Dứt điểm toàn bộ **phần web (backend + frontend)** để làm nền chạy 4 kịch bản: triển khai thật xoay vòng
refresh token (rotation), DPoP, KB3a, và nhóm endpoint mở rộng role/CRUD (§16). Sau đó **test end-to-end
toàn stack** ở cả hai trạng thái Before/After trước khi bàn giao cho phần phân tích (behavior + Wazuh) của Thiện.

**Trạng thái xuất phát (cuối tuần 2 — xem `report-week2.md`):** lab + Wazuh (decoder + rule nền) + khung mini
shop + Locust baseline đã xong; rotation mới ở mức **khung test KB3b `xfail`** (7 test, chưa cài code).

## 2. Tổng kết nhanh

**Đã làm được — PHẦN WEB COI NHƯ XONG 100% (Bảo):**

- [x] **Rotation + phát hiện tái sử dụng refresh token (KB3b) — cài thật** (commit `0c7962e`): xoay vòng
  cookie mỗi lần refresh, giữ nguyên family; tái sử dụng token cũ → khai tử cả family ngay (thu hồi cả
  refresh lẫn access đã cấp) + ghi sự kiện `refresh_reuse` (có `family_id`, **không** ghi token/hash).
  → **Đã bỏ 7 marker `xfail`** của tuần 2; 7 test KB3b trong `backend/tests/test_rotation.py` giờ **pass thật**
  (không còn `xfail`/`NotImplementedError` nào trong repo).
- [x] **DPoP (RFC 9449) — cài thật**: login/refresh gắn token với khóa client (`cnf.jkt`); mọi request API
  yêu cầu proof hợp lệ; chống replay (trùng `jti`), sai `htu`, dùng token như Bearer, token/refresh bị cắp
  đem dùng với khóa khác — đều bị từ chối.
- [x] **Nhóm endpoint mở rộng role/CRUD (§16)** + **KB4 mass assignment** + **KB3a token qua URL**: hoàn thiện
  backend lẫn frontend (role `customer`/`staff`/`manager`/`admin`, CRUD sản phẩm/đơn, `PATCH /api/me`,
  `admin/users`). Frontend React đã ký DPoP proof + refresh single-flight.
- [x] **Test unit toàn backend**: **258 passed** (chạy sạch, 0 fail, 0 xfail).
- [x] **Test end-to-end toàn stack qua Nginx (https) — 3 profile, không lỗi app nào** (xem §4): kịch bản đọc cờ
  trong `.env` để tự tính kết quả mong đợi nên dùng lại được cho mọi trạng thái.

- [x] **Script E2E đưa vào repo**: `backend/tests/e2e/run_e2e.py` (tên không có tiền tố `test_` nên `pytest`
  mặc định không gom; vẫn 258 test). Cách chạy trên lab: xem §4.
- [x] **Test luồng UI bằng Chrome thật (Playwright)** ở Before và After — **21/21 PASS cả hai**, kèm đối chứng
  âm chứng minh khóa liên tab (Web Locks) chặn được reuse khi bật rotation (xem §4.1). Script ở
  `backend/tests/e2e/run_ui.py` + `run_ui_refresh_race.py`.

**Đang làm / chưa xong:**

- [ ] (Treo, chờ Thiện) Hook gọi module hành vi vào handler login + `GET /api/orders/{id}` khi có `behavior.py`.
- [ ] Chạy lại `run_e2e.py` trên **lab Web Server** (mới chạy trên máy dev).
- [ ] (Cân nhắc) Seed tạo thêm đơn `pending` — xem §4.2.

**Phần phân tích/phản ứng (Thiện) — chưa bắt đầu trong tuần này:** xem §5.

---

## 3. Dọn nợ tuần 2: bỏ `xfail` rotation

- **Bối cảnh:** cuối tuần 2 rotation chỉ là khung test `xfail(strict=True, raises=NotImplementedError)` (7 test),
  đi kèm ghi chú: "tuần 3 cài xong → test XPASS báo đỏ → bỏ marker" (`report-week2.md` §6.3).
- **Kết quả:** rotation đã được cài thật ngay trong commit `0c7962e` ("Web hoàn thiện…"), và **marker `xfail`
  được bỏ cùng commit đó**. Vì vậy đầu tuần 3 không còn việc code cho mục này — chỉ còn ghi nhận lại ở đây.
- **Xác minh:** `grep -rn "xfail\|NotImplementedError" backend/` → rỗng. Chạy riêng
  `pytest tests/test_rotation.py` → **7 passed** (trước là 7 xfailed).
- **Ghi chú:** số liệu "117 passed, 7 xfailed" trong `report-week2.md` là bản ghi **đúng tại thời điểm chốt
  tuần 2**, giữ nguyên không sửa; trạng thái mới (bỏ xfail, 258 passed) ghi tại báo cáo tuần 3 này.

---

## 4. Test end-to-end toàn stack (Bảo)

Dựng toàn stack bằng Docker trên **máy dev** (`compose.dev.yml`, mạng 172.31, `LOG_HOST_DIR=D:/minishop-logs`),
seed lại DB (`--reset`), rồi bắn kịch bản E2E qua Nginx (`https://localhost`) cho từng profile. Kịch bản tự
đọc cờ trong `.env` để biết kết quả mong đợi, nên một file chạy đúng cho mọi trạng thái.

**Chạy lại trên lab** (trên Web Server, từ gốc repo, sau khi seed; cần venv có `backend/requirements-dev.txt`):

```bash
python backend/tests/e2e/run_e2e.py --base https://<IP Web Server> --log-dir /var/log/minishop
# đổi profile: sửa cờ .env → up -d --force-recreate nginx api → chạy lại; exit code 0 = mọi kiểm tra PASS
```

Script tạo thêm user `e2e_*` và vài đơn hàng → muốn dữ liệu sạch cho Locust/kịch bản thì seed lại `--reset`.

| Profile | Cờ chính | Kết quả |
|---|---|---|
| **Before** | tất cả control off, `TRUST_ANY_XFF=on`, `TOKEN_IN_URL=on` | **69/69 PASS** |
| **KB3b trung gian** | `TOKEN_ROTATION=on`, `DPOP=off` | **72/72 PASS** |
| **After** | tất cả control on, XFF/URL-token off | **80/80 PASS** |

**Các mảng đã chạy thật (không chỉ unit test):**

- **Hạ tầng/Nginx:** `/health`, SPA React + fallback, trang `/kb3a/` với `Referrer-Policy` đổi theo `TOKEN_IN_URL`,
  `GET /api/products` công khai.
- **Ma trận role (§16):** customer/staff/manager/admin trên CRUD sản phẩm, đơn hàng, `admin/users`. Sai role → 403,
  đơn người khác → 404, tổng tiền do server tính, trạng thái đơn chỉ đi tiến. **Role đọc từ DB:** admin hạ quyền
  một user → user đó mất quyền ngay dù access token cũ chưa hết hạn.
- **KB2 (BOLA):** Before đọc được đơn người khác (200) → After 404; `/invoice` cố ý mở ở cả hai trạng thái (đúng
  thiết kế biến thể KB2).
- **KB3a (token qua URL):** `?access_token=` dùng được ở Before → After 401.
- **KB3b (rotation):** Before dùng lại refresh cũ được (200); bật rotation → reuse 401, family bị khai tử, access
  token bị thu hồi, log có `refresh_reuse`.
- **KB4 (mass assignment):** Before `PATCH /api/me {role:"admin"}` → 200 leo quyền; After → 4xx (whitelist 2 trường).
- **DPoP (After):** thiếu proof / dùng như Bearer / token bị cắp + khóa khác / replay cùng `jti` / sai `htu` /
  refresh bị cắp — tất cả 401.
- **XFF:** Before header giả làm `src_ip` trong log = `6.6.6.6`; After không giả được.
- **Internal 8081:** thiếu/sai key → chặn; `revoke` giết cả access lẫn refresh; `lock` làm login fail + log
  `login_result=locked`; cổng này không truy cập được qua Nginx.
- **Log:** không chứa token/mật khẩu; mỗi dòng JSON hợp lệ, timestamp UTC.

**Giới hạn của lần test này (ghi để không ngộ nhận):**

- Chạy trên **máy dev**, chưa lặp lại trên **lab Web Server** — cần chạy lại trên lab khi tích hợp.
- `BEHAVIOR_MODULE=on` hiện **chưa có tác dụng** vì `backend/app/behavior.py` chưa tồn tại (phần Thiện): hai sự
  kiện `stuffing_suspect`, `bola_suspect` đã khai báo trong `logging_json.py` nhưng chưa có code sinh ra.
- Bản E2E trong repo kiểm log **chặt**: không token/mật khẩu nào trong cả `app.json` lẫn `nginx.json`, kể cả ở
  Before (`nginx.json` chỉ ghi `$uri`, không có query string, nên `?access_token=` không lọt vào log).

### 4.1. Test luồng UI bằng trình duyệt (Playwright + Chrome headless)

Điều khiển Chrome thật qua giao diện React (không gọi API tay), cả hai profile:

| Profile | Kết quả |
|---|---|
| Before | **21/21 PASS** |
| After (DPoP + rotation + authz) | **21/21 PASS** |

Các luồng đã click qua UI: đăng ký → đăng nhập (menu đúng role, nhãn "Khách hàng"); thêm giỏ → đặt hàng → hủy đơn
(hộp xác nhận); sửa hồ sơ (header cập nhật); customer vào trang staff/manager/admin → "không có quyền"; staff
chuyển trạng thái đơn; manager thêm → sửa → xóa sản phẩm (trang công khai mất sản phẩm); admin đổi role qua UI
(không tự đổi role mình được) → user được nâng staff đăng nhập thấy menu "Xử lý đơn"; ẩn danh vào trang cần đăng
nhập → `/login`; đăng xuất → cookie bị xóa, F5 vẫn ẩn danh, refresh cũ bị thu hồi phía server.

Kiểm phía bảo mật của SPA:

- Request API dùng đúng scheme theo `token_type` (Before `Bearer`; After `DPoP` + header proof).
- Access token **không** nằm trong `localStorage`/`sessionStorage`; refresh cookie **không** đọc được từ JS (HttpOnly).
- Khóa DPoP lưu trong IndexedDB với `privateKey.extractable = false`.
- **401 giữa phiên** (giả lập bằng cách chặn 1 request trả 401): client refresh đúng **1 lần** rồi gửi lại với
  proof/token **mới** → vẫn đăng nhập.
- **F5 giữ phiên**: 1 lần refresh, khóa DPoP lấy lại từ IndexedDB (After vẫn dùng được token gắn khóa).
- **Bị thu hồi phía server** (giả lập active response: `/internal/revoke` theo `user_id`) → thao tác kế tiếp đưa
  người dùng về `/login`, không treo UI.
- Không request nào mang `access_token=` trên URL; không lỗi JS chưa bắt.

**Đối chứng âm cho khóa liên tab (Web Locks, `docs/token-design.md` §9)** — ở After, giữ mỗi `/auth/refresh`
1 s ở tầng mạng trình duyệt để 3 tab F5 **thật sự** tranh chấp cùng một refresh cookie:

| Web Locks | `/auth/refresh` | Phiên |
|---|---|---|
| Bật (code hiện tại) | 200, 200, 200, 200 | **Còn** |
| Tắt (đối chứng) | 200, 401, 401, 401, 401 | **Bị khai tử** — backend ghi 2 sự kiện `refresh_reuse` |

→ Khóa liên tab là **cần thiết**: thiếu nó, người dùng mở nhiều tab sẽ tự bị đăng xuất khi bật rotation. Lần thử
đầu (3 tab F5 không giữ request) **không** tái hiện được tranh chấp vì các refresh không chồng nhau — nên con số
trong bảng trên mới là bằng chứng có giá trị.

**Script trong repo** (cùng thư mục `backend/tests/e2e/`, Playwright tách riêng ở `requirements-ui.txt`):

```bash
pip install -r backend/tests/e2e/requirements-ui.txt
python backend/tests/e2e/run_ui.py               # 21 kiểm tra UI, đọc cờ .env như run_e2e.py
python backend/tests/e2e/run_ui_refresh_race.py  # tranh chấp nhiều tab + đối chứng âm (tự bỏ qua khi rotation off)
# máy không có Chrome (Web Server Ubuntu): python -m playwright install --with-deps chromium, thêm --browser chromium
```

Đã chạy lại bản trong repo: Before UI 21/21 (race tự bỏ qua), After UI 21/21 + race đúng kỳ vọng — exit code 0 cả bốn.

### 4.2. Ghi chú dữ liệu seed (ảnh hưởng demo)

`backend/scripts/seed.py` gán cứng `status="paid"` cho **mọi** đơn seed, trong khi trang "Xử lý đơn" của staff mặc
định lọc `pending` → **seed xong mở trang staff sẽ thấy trống**, nút "Xác nhận thanh toán" chỉ xuất hiện sau khi
có customer đặt đơn mới. Không ảnh hưởng KB1–KB4 (KB2 chỉ cần đơn thuộc user khác), chỉ ảnh hưởng demo luồng staff.
Chưa sửa — cần thống nhất có nên seed thêm một ít đơn `pending`/`shipped` không (đổi seed thì đổi `seed-data.md`).

---

## 5. Việc còn lại (chủ yếu phần Thiện)

- [ ] **`backend/app/behavior.py`** — module đếm + ngưỡng (`docs/behavior-module.md`). Khi xong, Bảo gắn hook vào
  handler login (`stuffing_suspect`) và `GET /api/orders/{id}` (`bola_suspect`).
- [ ] **Rule tương quan Wazuh KB1–KB4** bám rule nền 100110/100130… (`docs/wazuh-response.md`), và **active
  response**: chặn IP qua `geo` map + reload Nginx; gọi `/internal/revoke`, `/internal/lock`.
- [ ] **Locust ký DPoP** khi `DPOP=on` (TODO `locust/locustfile.py:14`) để đo baseline cho profile After.
- [ ] **Script tấn công** trong `attacks/` (mới có `kb3a_collector.py`): KB1 (stuffing phân tán + giả XFF),
  KB2 (ffuf `/api/orders/{id}`), KB3b (replay refresh khi rotation bật), KB4 (`PATCH /api/me` leo quyền).

---

## 6. Tiêu chí hoàn thành tuần 3

- [x] Phần web chạy được đủ 4 kịch bản ở cả Before/After (đã chứng minh bằng E2E §4).
- [x] Không còn `xfail`/nợ kỹ thuật trong test backend (258 passed).
- [x] Script E2E nằm trong repo để tái dùng trên lab (`backend/tests/e2e/run_e2e.py`).
- [x] Luồng UI kiểm bằng trình duyệt thật ở Before + After (21/21), kèm đối chứng Web Locks.
- [ ] (Phụ thuộc Thiện) Behavior + Wazuh rule tương quan + active response chạy được ít nhất 1 kịch bản đầu-cuối.
