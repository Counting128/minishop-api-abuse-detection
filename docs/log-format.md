# Định dạng log cho Wazuh

Nguồn quyết định: CLAUDE.md §8 và §15.8. Mỗi sự kiện là một dòng JSON, mã hóa UTF-8.
Thời gian lấy theo UTC, định dạng ISO 8601. Wazuh agent đọc cả hai file bằng `log_format json`.

| File | Ai ghi | `log_type` |
|---|---|---|
| `/var/log/minishop/app.json` | API (`backend/app/logging_json.py`) | `request`, `auth`, `behavior` |
| `/var/log/minishop/nginx.json` | Nginx (access log) | `nginx` |

**Không file nào chứa** mật khẩu, access token hay refresh token đầy đủ, cookie, hash của refresh token,
query string, hoặc header `Referer`. Token chỉ xuất hiện dưới dạng `token_id` (claim `jti`).

## 1. `app.json`

Trường chung (luôn đứng đầu): `timestamp` (ví dụ `2026-10-13T08:15:30.123Z`), `log_type`, `request_id` (uuid4), `src_ip`.

### `log_type: "request"`

Mỗi request tới app chính (8000) ghi một dòng, trừ `/health`, `/docs`, `/docs/oauth2-redirect`, `/redoc`, `/openapi.json`.
Server internal 8081 không ghi dòng request (§15.5).

| Trường | Ghi chú |
|---|---|
| `user_id`, `token_id` | `null` nếu không có access token hợp lệ. Token có chữ ký và `exp` hợp lệ nhưng đã bị thu hồi/khóa vẫn được ghi (dòng `status: 401` kèm `token_id` = có người phát lại token đã thu hồi). Token sai chữ ký: cả hai `null` |
| `method`, `path` | `path` không có query string |
| `route` | Mẫu route, ví dụ `/api/orders/{id}`; `null` khi không khớp route nào (404) |
| `object_id` | Path param `id`: số nguyên, hoặc chuỗi (tối đa 64 ký tự) nếu không phải số; `null` nếu route không có `id` |
| `status`, `latency_ms`, `user_agent` | `user_agent` cắt tối đa 512 ký tự |

### `log_type: "auth"`

| Trường | Ghi chú |
|---|---|
| `action` | `login`, `refresh`, `logout` |
| `username` | Tên đăng nhập đã thử (cắt tối đa 128 ký tự) |
| `login_result` | Chỉ có với `login`: `success`, `wrong_password`, `unknown_user`, `locked`. Với `refresh`/`logout` luôn là `null` |
| `user_id` | `null` khi `unknown_user` |

**Quy ước (dùng khi viết rule Wazuh):** có dòng `auth` với `action` là `refresh` hoặc `logout` nghĩa là thao tác **đã thành công**.
Refresh/logout thất bại không sinh dòng `auth`. Refresh thất bại thấy qua dòng `request` có `route: "/auth/refresh"` và `status: 401`.
Logout luôn trả 204, kể cả khi không có cookie hợp lệ; trường hợp đó chỉ có dòng `request`, không có dòng `auth`.

Với `login`, mọi kết quả lỗi đều trả về cùng một response 401, còn log thì phân biệt chính xác (§15.2).
`stuffing_suspect` chỉ đếm `unknown_user` và `wrong_password`.

### `log_type: "behavior"`

Các trường: `event_type`, `user_id`, `token_id`, `count`, `window_s`, `threshold`, cộng thêm trường riêng theo loại:

- `stuffing_suspect`: khóa theo `src_ip`.
- `bola_suspect`: khóa theo `token_id`, thêm `owned_count`.
- `refresh_reuse`: thêm `family_id`.

## 2. `nginx.json`

Access log của Nginx đã được làm sạch, ghi riêng file (không chung với `app.json`). Định dạng `log_format minishop_json`
nằm trong `deploy/nginx/templates/default.conf.template`.

| Trường | Biến Nginx | Ghi chú |
|---|---|---|
| `timestamp` | `$time_iso8601` | Giờ địa phương của container kèm offset (image `nginx:alpine` mặc định UTC) |
| `log_type` | — | Luôn là `"nginx"` |
| `src_ip` | `$remote_addr` | IP sau bước realip, khớp `src_ip` trong `app.json`. Before (`TRUST_ANY_XFF=on`) có thể là IP giả từ `X-Forwarded-For` |
| `method` | `$request_method` | |
| `path` | `$uri` | Path đã chuẩn hóa, **không có query string** |
| `status` | `$status` | Số |
| `bytes` | `$body_bytes_sent` | Số |
| `request_time` | `$request_time` | Giây (số thực) |
| `user_agent` | `$http_user_agent` | |
| `limit_req` | `$limit_req_status` | `PASSED`, `REJECTED`, ... (rỗng nếu location không có limit_req) |

Không có `request_id`: Nginx không biết `request_id` mà API sinh ra. Muốn ghép hai file thì dùng `src_ip`, `path` và thời gian.

**Error log của Nginx không gửi về Wazuh** (để ở stderr / `docker logs`): khi `limit_req` chặn, error log ghi nguyên request
kèm query string và referrer, ở Before có thể chứa token.
