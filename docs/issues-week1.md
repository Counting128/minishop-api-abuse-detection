# Issues tuần 1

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

Unit test đã xanh (50 passed) nhưng chưa kiểm trên stack Docker thật. Chạy khi App VM sẵn sàng:

```bash
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
```

Kỳ vọng:

- `curl -k "https://<app>/health?access_token=abc"` → 200; `app.json` KHÔNG có dòng cho `/health` (đã loại trừ).
- `curl -k "https://<app>/api/products"` → tuần 1 chưa có route → 404; `app.json` PHẢI có 1 dòng
  `log_type:"request"`, `path:"/api/products"`, `route:null`, `status:404`, KHÔNG chứa `"abc"`.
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
