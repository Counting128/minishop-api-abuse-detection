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
