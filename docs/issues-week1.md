# Issues tuần 1

## Trạng thái & bàn giao (cho Thiện)

**Phần backend (Bảo) — ĐÃ XONG, 114 test xanh, đã push GitHub:**
- `auth.py` + `security.py`: login/refresh/logout, `get_current_user`, JWT ES256, refresh token trong Redis, thu hồi/khóa qua Redis.
- `routers/`: `/api/products`, `/api/orders/{id}` (BOLA cố ý ở Before), `/invoice` (cố ý mở), `/api/me`.
- `routers/internal.py` (cổng 8081): `/internal/revoke`, `/internal/lock`.
- `logging_json.py` + middleware: ghi `app.json` (request/auth/behavior).
- Nginx log sạch → `nginx.json`.
- `seed.py`: 26 user / 50 sản phẩm / ~247 đơn + `kb1_combos.txt` + `users.csv`.
- `common/dpop.py`: `make_dpop_proof` cho Locust/attack.

**Giao diện sẵn cho Thiện (đã chốt, cứ dựa vào):**
- Log: `app.json` (3 `log_type`) + `nginx.json` — định dạng đầy đủ ở `docs/log-format.md`. Decoder cần map `src_ip` → `srcip`.
- Active response gọi API nội bộ 8081 (header `X-Internal-Key`): `/internal/revoke` {token_id|user_id}, `/internal/lock` {user_id, seconds?}. Ưu tiên revoke theo `user_id`.
- Chặn IP KB1: ghi đè `deploy/nginx/blocklist.map` tại chỗ (cùng inode) rồi `nginx -s reload`.
- Dữ liệu: chạy `seed.py`; combo KB1 ở `attacks/kb1_combos.txt`; mật khẩu Locust ở `locust/users.csv`.
- DPoP proof cho Locust/attack: `from common.dpop import make_dpop_proof, DPoPKey`.

**Chưa chạy (chung):**
- [ ] Smoke test Docker end-to-end trên App VM — xem mục bên dưới. Đây là mốc 'xong tuần 1'.

**Việc tiếp theo của Thiện:**
- [ ] Dựng App VM (Ubuntu 24.04) + Wazuh OVA theo `docs/lab-setup.md`; cài Wazuh agent trên App VM.
- [ ] Wazuh decoder đọc `app.json` + `nginx.json` (`log_format json`), map `src_ip`→`srcip`.
- [ ] Rule tương quan KB1/KB2/KB3 + active response (chặn IP qua `blocklist.map`; gọi `/internal/revoke`, `/internal/lock`).
- [ ] `backend/app/behavior.py`: module đếm hành vi (cờ `BEHAVIOR_MODULE`), dùng Redis cửa sổ trượt, gọi `logging_json.log_behavior`; ngưỡng theo §9/§15.9 (stuffing_suspect, bola_suspect).
- [ ] Script tấn công: KB1 (dùng `kb1_combos.txt`, 20 IP, giả `X-Forwarded-For`), KB2 (ffuf duyệt `/api/orders/{id}` + `/invoice`), KB3 (3a Referer, 3b refresh reuse).
- [ ] Locust traffic hợp lệ (dùng `users.csv`, DPoP khi After); sinh `locust/constraints.txt`.
- [ ] Hiệu chỉnh ngưỡng rate limit Nginx và ngưỡng module bằng Locust.

## Việc còn treo

- [x] **Sinh `backend/constraints.txt`** (bước 7): `pip freeze` trong container `api` (31 gói, gồm
  pydantic/starlette/anyio/psycopg-binary...). Dockerfile đã cài kèm `-c constraints.txt`.
- [ ] **`locust/constraints.txt`**: chạy `pip freeze` trong venv Locust trên Client VM sau khi dựng Locust.
- [x] **Cập nhật CLAUDE.md** (bước 7): thêm `LOCK_DEFAULT_S=900` (§6), ghi chú `constraints.txt` (§3),
  ghi chú `/docs` app chính (§6).

## Cần hiệu chỉnh bằng Locust

- [ ] **Ngưỡng rate limit Nginx** (`deploy/nginx/templates/default.conf.template`): hiện `rate=50r/s`,
  `burst=100 nodelay`, key `$binary_remote_addr`. Đây là baseline chống hammering thô, CÓ ở cả Before
  và After. Phải đủ lỏng để (a) mỗi IP tấn công KB1 (~25 lần) không bị chặn, và (b) traffic hợp lệ của
  Locust từ Client VM (một IP) không bị 429. Chạy Locust rồi chỉnh lại nếu thấy 429 trong traffic sạch.

## Ghi chú

- App chính (cổng 8000) để nguyên `/docs`, `/redoc`, `/openapi.json` bật theo mặc định FastAPI:
  không thuộc kịch bản nào (KB2 dò ID bằng ffuf, không dò endpoint) và không ảnh hưởng số liệu.
  Không thêm cờ. Báo cáo phần hardening sẽ nhắc việc tắt /docs ở môi trường thật.
- `pyjwt` và `cryptography` phải cùng phiên bản ở `backend/requirements.txt` và
  `locust/requirements.txt` (DPoP proof ký ở Locust, kiểm tra ở backend).

## Chưa làm / cần follow-up

### [Tuần 1] Smoke test Docker end-to-end (CHƯA chạy)

Unit test đã xanh (114 passed) nhưng chưa kiểm trên stack Docker thật. Chạy khi App VM sẵn sàng:

```bash
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
```

Kỳ vọng:

- Chạy seed để có dữ liệu:
  `docker compose --env-file .env -f deploy/docker-compose.yml exec api python -m scripts.seed`
- `curl -k "https://<app>/health?access_token=abc"` → 200; `app.json` KHÔNG có dòng cho `/health`.
- `curl -k "https://<app>/api/products"` → 200, trả danh sách sản phẩm; `app.json` có 1 dòng
  `log_type:"request"`, `path:"/api/products"`, `route:"/api/products"`, `status:200`, KHÔNG chứa `"abc"`.
- `curl -k "https://<app>/api/khong-ton-tai"` → 404; `app.json` có dòng `route:null`, `status:404`.
- `tail /var/log/minishop/app.json` trên App VM thấy log JSON xuất hiện.

Điều kiện môi trường:

- `.env` trên App VM: `LOG_HOST_DIR=/var/log/minishop` (bản dev đang trỏ path scratchpad Windows cũ — phải đổi).
- Wazuh agent (Thiện) đọc `/var/log/minishop/app.json` với `log_format json`.

Log Nginx (`nginx.json`, xem `docs/log-format.md` §2):

- `curl -k "https://<app>/health?access_token=abc"` → `nginx.json` CÓ dòng `log_type:"nginx"`, `path:"/health"`;
  cả file `nginx.json` KHÔNG chứa `abc`.
- Wazuh agent (Thiện) đọc thêm `/var/log/minishop/nginx.json` với `log_format json`.

Đây là mốc "xong tuần 1" theo CLAUDE.md §14.

### [KB3a] Referrer-Policy cho trang nạn nhân

Trang nạn nhân (khi dựng) phải được phục vụ với `Referrer-Policy: unsafe-url` khi `TOKEN_IN_URL=on`: gắn header ở Nginx
theo cờ, hoặc dùng thẻ `<meta name="referrer" content="unsafe-url">` trong trang. Header do middleware API gắn
(`ReferrerPolicyMiddleware`) chưa đủ, vì trình duyệt áp policy theo trang HTML đang mở chứ không theo response JSON
của API. Mặc định trình duyệt dùng `strict-origin-when-cross-origin`, chỉ gửi origin chứ không gửi query, nên thiếu
header này thì token không lộ và KB3a ở Before không tái hiện được.

### [Internal] Chọn revoke theo user_id hay token_id (cho script active response)

Active response bền vững nên **revoke theo `user_id`** (watermark `user:revoke_after` vĩnh viễn, không TTL):
token cấp trước mốc chết luôn, kể cả sau khi lock hết hạn. Revoke theo `token_id` chỉ hiệu lực khi token còn
trong `ACCESS_TOKEN_TTL_S` (5 phút), vì `jti_family:{jti}` hết hạn theo access token — quá đó `/internal/revoke`
`{token_id}` trả `revoked:false` dù family (refresh) vẫn sống 24h. KB2 bắt token đang hoạt động nên thực tế luôn
còn tươi, nhưng script nên ưu tiên `user_id` khi đã tương quan ra được tài khoản.
