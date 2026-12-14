# Định dạng log cho Wazuh

Nguồn quyết định: CLAUDE.md §8 và §15.8. Mỗi sự kiện là một dòng JSON, mã hóa UTF-8.
Thời gian lấy theo UTC, định dạng ISO 8601. Wazuh agent đọc cả hai file bằng `log_format json`.

| File | Ai ghi | `log_type` |
|---|---|---|
| `/var/log/minishop/app.json` | API (`backend/app/logging_json.py`) | `request`, `auth`, `behavior`, `audit` |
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
| `user_id`, `token_id` | `null` nếu không có access token hợp lệ. Token có chữ ký và `exp` hợp lệ nhưng đã bị thu hồi/khóa vẫn được ghi (dòng `status: 401` kèm `token_id` = có người phát lại token đã thu hồi). Token sai chữ ký: cả hai `null`. Từ tuần 9, `DPOP=on` mà gửi token bằng scheme `Bearer` thì token vẫn được kiểm chữ ký (rồi 401) nên dòng log có `user_id`/`token_id` |
| `method`, `path` | `path` không có query string |
| `route` | Mẫu route, ví dụ `/api/orders/{id}`; `null` khi không khớp route nào (404) |
| `object_id` | Path param `id`: số nguyên, hoặc chuỗi (tối đa 64 ký tự) nếu không phải số; `null` nếu route không có `id` |
| `status`, `latency_ms`, `user_agent` | `user_agent` cắt tối đa 512 ký tự |

### `log_type: "auth"`

| Trường | Ghi chú |
|---|---|
| `action` | `login`, `refresh`, `logout`, `register` (§16.4) |
| `username` | Tên đăng nhập đã thử (cắt tối đa 128 ký tự) |
| `login_result` | Chỉ có với `login`: `success`, `wrong_password`, `unknown_user`, `locked`, `invalid_dpop`. Với `refresh`/`logout`/`register` luôn là `null` |
| `user_id` | `null` khi `unknown_user` hoặc `invalid_dpop` |

**Quy ước (dùng khi viết rule Wazuh):** có dòng `auth` với `action` là `refresh`, `logout` hoặc `register` nghĩa là thao tác **đã thành công**.
Refresh/logout/register thất bại không sinh dòng `auth`. Refresh thất bại thấy qua dòng `request` có `route: "/auth/refresh"` và `status: 401`.
Đăng ký trùng username/email thấy qua dòng `request` có `route: "/auth/register"` và `status: 409` — một `src_ip` sinh nhiều
dòng này là dấu hiệu dò tài khoản (§16.7).
Logout luôn trả 204, kể cả khi không có cookie hợp lệ; trường hợp đó chỉ có dòng `request`, không có dòng `auth`.

Với `login`, mọi kết quả lỗi đều trả về cùng một response 401, còn log thì phân biệt chính xác (§15.2).
`stuffing_suspect` chỉ đếm `unknown_user`; `login_fail_global` đếm `unknown_user` và `wrong_password` (chốt 2026-11-10, `docs/behavior-module.md` §3).

`invalid_dpop` (chốt 2026-11-10): khi `DPOP=on`, login thiếu hoặc sai proof bị từ chối **trước** bước kiểm mật khẩu. Dòng này chỉ để đợt dò ở After không vô hình: `user_id` luôn `null` (app không tra DB), không vào bộ đếm hành vi nào. Luật Wazuh 100204 (level 5).

### `log_type: "behavior"`

Các trường: `event_type`, `user_id`, `token_id`, `count`, `window_s`, `threshold`, cộng thêm trường riêng theo loại:

- `stuffing_suspect`: khóa theo `src_ip` (số username **không tồn tại** khác nhau đã thử).
- `login_fail_global`: tổng login sai **toàn hệ thống**, không khóa theo IP; `user_id`/`token_id` = `null`, `src_ip` là IP
  của lần login làm vượt ngưỡng (không dùng để chặn IP). Chốt 2026-11-03.
- `bola_suspect`: khóa theo `user_id` (vẫn ghi `token_id` của request), thêm `owned_count`.
- `refresh_reuse`: thêm `family_id`. Ghi bởi rotation (không phụ thuộc `BEHAVIOR_MODULE`), cố định `count=1`,
  `window_s=0`, `threshold=1`, `token_id=null`; mỗi vụ tái sử dụng đúng một dòng (docs/token-design.md §3).
- `refresh_key_mismatch` (H6, tuần 8): thêm `family_id`, cùng quy ước `count=1, window_s=0, threshold=1, token_id=null`
  như `refresh_reuse`. Ghi khi `DPOP=on` và refresh token **đã gắn khóa** được gửi **không kèm** header DPoP, hoặc kèm
  proof hợp lệ nhưng ký bằng **khóa khác** (KB3b ở After). Proof có mặt nhưng hỏng (iat lệch, jti lặp) không ghi vì có
  thể là lỗi của client thật. Không khai tử family (nạn nhân giữ phiên). Luật Wazuh 100231 (level 12), không gắn active response.
- `mass_assignment_attempt` (H6, tuần 8): thêm `rejected_fields` (chuỗi tên cột, cách nhau dấu phẩy, vd `"role"`),
  `count` = số trường bị cấm, `window_s=0`, `threshold=1`. Ghi khi `PROPERTY_AUTHZ=on` và `PATCH /api/me` bị 422 vì có
  **cột của User ngoài whitelist** (`role`, `username`, ...). Trường lạ không phải cột hoặc giá trị sai của trường được
  phép thì không ghi. Luật Wazuh 100262 (level 12), không gắn active response.

- `stuffing_compromise` (tuần 9): login thành công từ `src_ip` bị gắn cờ `stuffing_suspect` trong cùng cửa sổ (kể cả
  login trước lúc gắn cờ). `user_id` = tài khoản bị chiếm, `token_id=null`, `count=1`, `threshold=1`, `window_s` = cửa sổ
  KB1. Chỉ khi `BEHAVIOR_MODULE=on`. Luật Wazuh 100212 (level 12) → khóa tài khoản (`docs/behavior-module.md` §5.1).
- `foreign_object_read` (tuần 9): server **trả** đơn của người khác cho customer. Thêm `object_id`, `owner_user_id`,
  `route` (mẫu route: `/api/orders/{id}` hoặc `/api/orders/{id}/invoice`); `count=1, window_s=0, threshold=1`. Chỉ khi
  `BEHAVIOR_MODULE=on`. Luật Wazuh 100221 (level 12), không gắn active response.
- `access_key_mismatch` (tuần 9): `DPOP=on`, access token **đã gắn khóa** dùng như Bearer / không kèm proof / kèm proof
  ký bằng khóa khác. `user_id`, `token_id` của token bị trộm; `count=1, window_s=0, threshold=1`. Ghi ở mọi trạng thái
  `BEHAVIOR_MODULE`. Luật Wazuh 100232 (level 12), không gắn active response.

Hai sự kiện H6 ghi ở mọi trạng thái `BEHAVIOR_MODULE` (giống `refresh_reuse`): chúng là bằng chứng do chính control
tạo ra, không phải bộ đếm theo ngưỡng.

### `log_type: "audit"` (§16.6)

Thay đổi quyền. Ghi ở **mọi trạng thái cờ**, không phụ thuộc `BEHAVIOR_MODULE`. Hiện chỉ có `event_type: "role_change"`,
ghi khi role của một user **thực sự đổi** (đặt lại đúng role cũ thì không ghi).

| Trường | Ghi chú |
|---|---|
| `event_type` | `role_change` |
| `actor_user_id` | Người thực hiện |
| `target_user_id` | Người bị đổi role (bằng `actor_user_id` khi tự đổi qua `PATCH /api/me`) |
| `old_role`, `new_role` | `customer`, `staff`, `manager`, `admin` |
| `route` | Mẫu route gây ra thay đổi |

**Quy tắc cho Wazuh (KB4):** `route` khác `"/api/admin/users/{id}/role"` = **leo quyền chắc chắn** (mass assignment) → rule mức cao.
Không dựa vào ngưỡng nên không lách được bằng pacing.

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
