# Báo cáo tuần 1

> **Đây là báo cáo sống của tuần 1.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Bản báo cáo nộp đầy đủ (có hình minh họa): `reports/Tuan1/BaoCao_Tuan1.pdf`. File này là bản tóm tắt
> trạng thái để bàn giao + theo dõi việc treo; khi mâu thuẫn, lấy `BaoCao_Tuan1.pdf` làm chuẩn.

## 1. Tổng kết nhanh

**Đã làm được (4/4 tiêu chí tuần 1 ĐẠT — xem BaoCao_Tuan1 Mục VI):**

- Toàn bộ backend (Bảo): auth/token, routers, log JSON, endpoint internal, seed, `common/dpop.py`.
  114 unit test xanh, đã push GitHub.
- Hạ tầng deploy: compose, Nginx (log sạch `nginx.json`, rate limit baseline, realip, geo blocklist),
  khóa ES256, cert TLS, `backend/constraints.txt`.
- **Lab đầy đủ (Thiện):** 4 máy Kali, Client, Web Server, Wazuh Server trên Proxmox, 2 mạng, đồng bộ giờ Chrony, snapshot
  sạch cả 4 máy; Wazuh Manager + agent Web Server active.
- **Chạy thử end-to-end trên Web Server:** stack Docker 4 service healthy, Kali gọi qua Nginx OK, cổng đúng
  (chỉ 443 + `127.0.0.1:8081`), log JSON ra `/var/log/minishop/` và tới được Wazuh (index
  `wazuh-archives-*`). Đây là mốc "xong tuần 1" theo CLAUDE.md §14 — **đã đạt.**

**Chưa làm được (chuyển sang tuần 2):**

- [ ] **Wazuh chưa tách trường JSON** (chỉ `data.srcip` ra field; xem §3.1) — phải sửa trước khi viết luật.
- [ ] **seed.py ghi file lỗi quyền** — DB OK nhưng 2 file mẫu phải workaround thủ công (xem §3.1).
- [ ] Rule nền/tương quan Wazuh, module hành vi `behavior.py`, script tấn công KB1–KB3, Locust (chưa bắt đầu).
- [ ] `locust/constraints.txt` (chờ dựng Locust trên Client).
- [ ] Hiệu chỉnh ngưỡng rate limit Nginx bằng Locust.

---

## 2. Phần backend (Bảo) — ĐÃ XONG, 114 test xanh, đã push GitHub

- [x] `auth.py` + `security.py`: login/refresh/logout, `get_current_user`, JWT ES256, refresh token trong Redis, thu hồi/khóa qua Redis.
- [x] `routers/`: `/api/products`, `/api/orders/{id}` (BOLA cố ý ở Before), `/invoice` (cố ý mở), `/api/me`.
- [x] `routers/internal.py` (cổng 8081): `/internal/revoke`, `/internal/lock`.
- [x] `logging_json.py` + middleware: ghi `app.json` (request/auth/behavior).
- [x] Nginx log sạch → `nginx.json`.
- [x] `seed.py`: 26 user / 50 sản phẩm / ~247 đơn + `kb1_combos.txt` + `users.csv` (ghi file còn lỗi — §3.1).
- [x] `common/dpop.py`: `make_dpop_proof` cho Locust/attack.

### Giao diện sẵn cho Thiện (đã chốt, cứ dựa vào)

- Log: `app.json` (3 `log_type`) + `nginx.json` — định dạng đầy đủ ở `docs/log-format.md`. Decoder cần map `src_ip` → `srcip`.
- Active response gọi API nội bộ 8081 (header `X-Internal-Key`): `/internal/revoke` {token_id|user_id}, `/internal/lock` {user_id, seconds?}. Ưu tiên revoke theo `user_id`.
- Chặn IP KB1: ghi đè `deploy/nginx/blocklist.map` tại chỗ (cùng inode) rồi `nginx -s reload`.
- Dữ liệu: chạy `seed.py`; combo KB1 ở `attacks/kb1_combos.txt`; mật khẩu Locust ở `locust/users.csv`.
- DPoP proof cho Locust/attack: `from common.dpop import make_dpop_proof, DPoPKey`.

---

## 3. Chưa làm được / chuyển sang tuần 2

### 3.1. Hai vấn đề tồn thật sự của tuần 1 (BaoCao_Tuan1 Mục V–VI)

**(a) Wazuh chưa tách trường JSON.** Log API đã lên Discover (`wazuh-archives-*`), nhưng **chỉ `data.srcip`**
được tách thành field; các trường khác (`log_type, path, status, user_id, token_id, object_id, route`) *không*
thành field tìm được — lọc `data.log_type` không ra, phải tìm trong `full_log`. Nghi do decoder tùy biến
`minishop-srcip` làm Wazuh không parse JSON như bình thường. **Phải sửa trước khi viết luật KB1–KB3.**

**(b) seed.py ghi file lỗi quyền.** Bước ghi DB thành công, nhưng bước ghi `kb1_combos.txt` + `users.csv`
tính sai đường dẫn trong container (cố tạo thư mục `/attacks`) nên lỗi quyền. Tạm workaround bằng thư mục tạm
rồi chép ra (kết quả 500 + 22 dòng). **Cần sửa trong `seed.py` để một lệnh seed là ra file, khỏi làm thủ công.**

> Smoke test Docker end-to-end (mốc "xong tuần 1") **đã chạy xong** — kết quả ở §1 và BaoCao_Tuan1 Mục V
> (Hình 60–67). Không còn là việc treo.

### 3.2. Việc tiếp theo của Thiện (lab đã dựng xong, còn phần phân tích/phản ứng)

- [x] Dựng Web Server + Wazuh OVA, cài agent; decode log đưa được lên Discover (có `data.srcip`).
- [ ] **Sửa decoder** để tách đủ trường JSON (xem §3.1a), map `src_ip`→`srcip`, đọc cả `app.json` + `nginx.json`.
- [ ] Rule tương quan KB1/KB2/KB3 + active response (chặn IP qua `blocklist.map`; gọi `/internal/revoke`, `/internal/lock`).
- [ ] `backend/app/behavior.py`: module đếm hành vi (cờ `BEHAVIOR_MODULE`), dùng Redis cửa sổ trượt, gọi `logging_json.log_behavior`; ngưỡng theo §9/§15.9 (stuffing_suspect, bola_suspect).
- [ ] Script tấn công: KB1 (dùng `kb1_combos.txt`, 20 IP, giả `X-Forwarded-For`), KB2 (ffuf duyệt `/api/orders/{id}` + `/invoice`), KB3 (3a Referer, 3b refresh reuse).
- [ ] Locust traffic hợp lệ (dùng `users.csv`, DPoP khi After); sinh `locust/constraints.txt`.
- [ ] Hiệu chỉnh ngưỡng rate limit Nginx và ngưỡng module bằng Locust.

### 3.3. Việc còn treo

- [x] **Sinh `backend/constraints.txt`**: `pip freeze` trong container `api` (31 gói). Dockerfile đã cài kèm `-c constraints.txt`.
- [ ] **`locust/constraints.txt`**: chạy `pip freeze` trong venv Locust trên Client sau khi dựng Locust.
- [x] **Cập nhật CLAUDE.md**: thêm `LOCK_DEFAULT_S=900` (§6), ghi chú `constraints.txt` (§3), ghi chú `/docs` app chính (§6).

### 3.4. Cần hiệu chỉnh bằng Locust

- [ ] **Ngưỡng rate limit Nginx** (`deploy/nginx/templates/default.conf.template`): hiện `rate=50r/s`,
  `burst=100 nodelay`, key `$binary_remote_addr`. Đây là baseline chống hammering thô, CÓ ở cả Before
  và After. Phải đủ lỏng để (a) mỗi IP tấn công KB1 (~25 lần) không bị chặn, và (b) traffic hợp lệ của
  Locust từ Client (một IP) không bị 429. Chạy Locust rồi chỉnh lại nếu thấy 429 trong traffic sạch.

---

## 4. Ghi chú & follow-up kỹ thuật

> Các mục dưới được code trong repo trỏ tới (comment trong `main.py`, `token-design.md`...), giữ nguyên tiêu đề.

### Ghi chú chung

- App chính (cổng 8000) để nguyên `/docs`, `/redoc`, `/openapi.json` bật theo mặc định FastAPI:
  không thuộc kịch bản nào (KB2 dò ID bằng ffuf, không dò endpoint) và không ảnh hưởng số liệu.
  Không thêm cờ. Báo cáo phần hardening sẽ nhắc việc tắt /docs ở môi trường thật.
- `pyjwt` và `cryptography` phải cùng phiên bản ở `backend/requirements.txt` và
  `locust/requirements.txt` (DPoP proof ký ở Locust, kiểm tra ở backend).

### [KB3a] Referrer-Policy cho trang nạn nhân

Trang nạn nhân (khi dựng) phải được phục vụ với `Referrer-Policy: unsafe-url` khi `TOKEN_IN_URL=on`: gắn header ở Nginx
theo cờ, hoặc dùng thẻ `<meta name="referrer" content="unsafe-url">` trong trang. Header do middleware API gắn
(`ReferrerPolicyMiddleware`) chưa đủ, vì trình duyệt áp policy theo trang HTML đang mở chứ không theo response JSON
của API. Mặc định trình duyệt dùng `strict-origin-when-cross-origin`, chỉ gửi origin chứ không gửi query, nên thiếu
header này thì token không lộ và KB3a ở Before không tái hiện được.

> **Cập nhật tuần 9 (2026-12-11):** KB3a đã đổi bản chất — bỏ hoàn toàn cơ chế Referrer-Policy / `TOKEN_IN_URL` /
> trang tĩnh `/kb3a/` nói ở trên, thay bằng script quảng cáo độc hại nhúng trong SPA trộm access token in-memory
> (hook `fetch`) rồi bấm × mở tab sang Kali (`?t=`); control giờ là DPoP. Phần trên giữ lại làm lịch sử. Xem
> `docs/scenarios.md` (KB3a), `docs/token-design.md` §8, `reports/Tuan9/report-week9.md` §3.4.

### [Internal] Chọn revoke theo user_id hay token_id (cho script active response)

Active response bền vững nên **revoke theo `user_id`** (watermark `user:revoke_after` vĩnh viễn, không TTL):
token cấp trước mốc chết luôn, kể cả sau khi lock hết hạn. Revoke theo `token_id` chỉ hiệu lực khi token còn
trong `ACCESS_TOKEN_TTL_S` (5 phút), vì `jti_family:{jti}` hết hạn theo access token — quá đó `/internal/revoke`
`{token_id}` trả `revoked:false` dù family (refresh) vẫn sống 24h. KB2 bắt token đang hoạt động nên thực tế luôn
còn tươi, nhưng script nên ưu tiên `user_id` khi đã tương quan ra được tài khoản.
