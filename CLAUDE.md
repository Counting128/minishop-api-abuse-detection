# CLAUDE.md – Đồ án: Phát hiện lạm dụng API và đánh cắp token dựa trên phân tích hành vi

File này mô tả toàn bộ bối cảnh và các quyết định ĐÃ CHỐT của dự án. Khi viết code, tuân theo đúng các quyết định dưới đây; nếu thấy cần thay đổi, hỏi lại thay vì tự đổi.

## 1. Tổng quan

- Đồ án chuyên ngành (10 tuần), nhóm 2 người:
  - **Trần Gia Bảo**: backend FastAPI, cơ chế token (rotation, DPoP), phân quyền đối tượng, log JSON, endpoint internal, frontend React, kịch bản KB2 và KB3.
  - **Bùi Quang Thiện**: lab VMware, Docker Compose, Wazuh (decoder, rule, active response), module phân tích hành vi, script tấn công, Locust, kịch bản KB1.
- Sản phẩm: một **mini shop** (sản phẩm, đơn hàng, hồ sơ; vai trò User/Admin) cố ý có lỗ hổng ở trạng thái **Before**, và được bảo vệ ở trạng thái **After**. Đánh giá theo dạng **Before → Security Control → After** trên 3 kịch bản.
- Điểm chính: phát hiện hành vi **theo tài khoản/token ngay trong ứng dụng** (hướng OWASP AppSensor), kết hợp xoay vòng refresh token có phát hiện tái sử dụng (RFC 9700) và DPoP (RFC 9449), đẩy về Wazuh để tương quan và phản ứng tự động.

## 2. Lab và mạng

| VM | Hệ điều hành | IP | Ghi chú |
|---|---|---|---|
| Kali | Kali Linux (rolling) | External .10, IP ảo .101–.120 | Tấn công |
| Client | Ubuntu Server 24.04 LTS | External .20 | Locust (traffic hợp lệ) |
| App VM | Ubuntu Server 24.04 LTS | External .30, SOC .11 | Docker Compose, Wazuh agent 4.14.8 |
| Wazuh | OVA chính thức (Wazuh 4.14.8) | SOC .10 | Manager, indexer, dashboard |

- External: `192.168.50.0/24`; SOC: `10.10.30.0/24`.
- Trong App VM, Docker có 2 mạng:
  - `frontend` `172.20.0.0/24`: Nginx ↔ API.
  - `backend` `172.21.0.0/24`, `internal: true`: API ↔ PostgreSQL, Redis.
- App VM chỉ mở 443 ra ngoài. API, DB, Redis **không publish cổng** ra ngoài.
- Tất cả VM đồng bộ giờ bằng chrony. Thời gian trong log dùng **UTC, ISO 8601**.

## 3. Stack

- Python 3.13 (Docker image `python:3.13-slim`, khớp máy test), FastAPI, Uvicorn, SQLAlchemy 2, PostgreSQL, Redis.
- PyJWT kèm `cryptography` (ký và kiểm tra JWT, DPoP proof ES256), `argon2-cffi` (băm mật khẩu).
- Nginx làm reverse proxy và phục vụ frontend React (React làm sau tuần 2).
- Locust (traffic hợp lệ), ffuf, Burp Suite, script Python `httpx` (tấn công).
- Ghim phiên bản trong `requirements.txt` (gói trực tiếp); `backend/constraints.txt` (sinh bằng
  `pip freeze` trong container `api`) khóa thêm gói kéo theo để Before/After tái lập được. Dockerfile
  cài bằng `pip install --only-binary=:all: -c constraints.txt -r requirements.txt`.

## 4. Cấu trúc repo

```
backend/
  app/
    main.py            # tạo app, mount router, middleware
    config.py          # đọc .env: cờ Before/After, ngưỡng, secret
    models.py          # SQLAlchemy models
    db.py
    auth.py            # login, refresh, logout, JWT, rotation, DPoP
    routers/           # products, orders, me, internal
    behavior.py        # module phân tích hành vi (đếm bằng Redis)
    logging_json.py    # ghi log JSON
  scripts/seed.py      # tạo dữ liệu mẫu + danh sách KB1
  tests/
deploy/
  docker-compose.yml
  nginx/               # 1 template + 2 snippet realip_on/off.conf (chọn bằng envsubst theo TRUST_ANY_XFF), file geo map chặn IP, certs/
  keys/                # cặp khóa EC ký token (gitignore)
attacks/               # script tấn công (kb1_combos.txt sinh ra, gitignore)
locust/
docs/                  # log-format.md, lab-setup.md, issues-weekN.md
.env.example           # KHÔNG commit .env
```

## 5. Cờ cấu hình Before/After

Before/After chuyển bằng cờ, **không** đổi bằng nhánh Git hay sửa code.

| Cờ | Before | After | Tác dụng |
|---|---|---|---|
| `OBJECT_AUTHZ` | off | on | Kiểm tra quyền sở hữu ở `GET /api/orders/{id}` |
| `TOKEN_ROTATION` | off | on | Xoay vòng refresh token, phát hiện tái sử dụng |
| `DPOP` | off | on | Bắt buộc DPoP proof, token gắn với khóa client |
| `BEHAVIOR_MODULE` | off | on | Bật module đếm hành vi và ghi sự kiện |
| `TRUST_ANY_XFF` | on | off | Before: Nginx `set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For;` và uvicorn tin mọi proxy |
| `TOKEN_IN_URL` | on | off | Before: chấp nhận access token qua query string `?access_token=` |

Ngoài ra ở Before: tắt luật tùy chỉnh và active response trên Wazuh. KB3b chạy thêm trạng thái trung gian: `TOKEN_ROTATION=on`, `DPOP=off`.

## 6. API

| Endpoint | Ghi chú |
|---|---|
| `POST /auth/login` | Trả access token; refresh token đặt trong cookie |
| `POST /auth/refresh` | Đổi refresh token (rotation khi bật) |
| `POST /auth/logout` | Thu hồi family của refresh token |
| `GET /api/products` | Công khai |
| `GET /api/orders/{id}` | Kiểm tra quyền khi `OBJECT_AUTHZ=on` |
| `GET /api/orders/{id}/invoice` | **CỐ Ý không kiểm tra quyền ở cả hai trạng thái** (biến thể KB2: chứng minh module vẫn phát hiện khi lập trình viên sót kiểm tra). Ghi chú rõ trong code. |
| `GET /api/me` | Hồ sơ của chính user |
| `GET /health` | |

API chạy **2 server uvicorn trong cùng một container** (một process): server chính ở `8000` (có `--proxy-headers`), server internal ở `8081`.

Endpoint internal (chỉ cho script active response):
- Chạy trên cổng riêng `8081`, publish **chỉ trên `127.0.0.1` của App VM** (`127.0.0.1:8081:8081`). Cổng `8000` không publish ra host.
- Bắt buộc header `X-Internal-Key` (lấy từ `.env`).
- `POST /internal/revoke` (theo `token_id` hoặc `user_id`), `POST /internal/lock` (khóa tạm `user_id` trong N giây; mặc định `LOCK_DEFAULT_S=900` giây = 15 phút, khớp thời gian chặn IP KB1, đọc từ `.env`).

App chính (8000) để nguyên `/docs`, `/redoc`, `/openapi.json` bật mặc định: không thuộc kịch bản nào, không ảnh hưởng số liệu. Báo cáo phần hardening sẽ nhắc việc tắt chúng ở môi trường thật.

## 7. Token

- **Access token**: JWT ký **ES256** (cùng họ khóa với DPoP cho nhất quán; cặp khóa EC đặt trong file, đường dẫn lấy từ `.env`), sống 5 phút. Claims: `sub` (user_id), `jti` (token_id), `iat`, `exp`, và `cnf.jkt` khi bật DPoP. Trả về trong body; frontend giữ trong bộ nhớ.
- **Refresh token**: chuỗi ngẫu nhiên (không phải JWT), sống `REFRESH_TOKEN_TTL_S=86400` (1 ngày), lưu dạng hash trong Redis kèm `family_id` và `user_id`. Đặt trong cookie `HttpOnly; Secure; SameSite=Strict; Path=/auth` (xem §15: đổi từ `/auth/refresh` để cookie đến được cả `/auth/logout`).
- **Rotation** (RFC 9700 §4.14.2): mỗi lần refresh cấp token mới, token cũ bị vô hiệu nhưng vẫn nhớ quan hệ. Nếu token đã vô hiệu bị dùng lại: **API tự thu hồi cả family ngay** (đây là cơ chế ngăn chặn, không chờ Wazuh) và ghi sự kiện `refresh_reuse`.
- **DPoP** (RFC 9449 §4.3): kiểm tra đủ các bước: `typ` phải là `dpop+jwt`, `alg` bất đối xứng (ES256), chữ ký khớp `jwk`, `jwk` không chứa khóa riêng, `htm`/`htu` khớp request, `iat` trong cửa sổ 60 giây, `ath` khớp hash access token, khóa khớp `cnf.jkt`. Lưu `jti` của proof trong Redis trong thời gian cửa sổ để chặn dùng lại proof. Refresh token cũng gắn với khóa DPoP.
- Phía trình duyệt: khóa DPoP tạo bằng WebCrypto **không xuất được**, lưu trong IndexedDB.
- Hàm dùng chung `make_dpop_proof(method, url, access_token=None)` (Python, PyJWT) cho Locust và script. Lưu ý PyJWT mặc định đặt `typ`, phải ghi đè thành `dpop+jwt`. (Thực tế proof phải gắn với một khóa, nên khóa do `DPoPKey` trong `common/dpop.py` giữ và signature là `make_dpop_proof(key, method, url, access_token=None, nonce=None)`.)

## 8. Log JSON

Ghi ra thư mục bind mount `/var/log/minishop/` (không dùng `docker logs`), mỗi sự kiện một dòng JSON. Wazuh agent đọc bằng `log_format json`. Decoder phía Wazuh ánh xạ `src_ip` → `srcip` (việc của Thiện).

**Không bao giờ ghi mật khẩu, token đầy đủ, hay cookie vào log.** Chỉ ghi `token_id` (jti).

Trường chung: `timestamp`, `log_type`, `request_id`, `src_ip`.

1. `log_type: "request"` – mỗi request:
   `user_id` (null nếu chưa đăng nhập), `token_id`, `method`, `path`, `route` (dạng mẫu, ví dụ `/api/orders/{id}`), `object_id` (ID đơn hàng nếu có), `status`, `latency_ms`, `user_agent`.
2. `log_type: "auth"` – đăng nhập, refresh, logout:
   `action` (`login`, `refresh`, `logout`), `username` (tên đăng nhập đã thử), `login_result` (`success`, `wrong_password`, `unknown_user`, `locked`), `user_id` (nếu có).
3. `log_type: "behavior"` – sự kiện do module/cơ chế token sinh ra:
   `event_type`, `user_id`, `token_id`, `count`, `window_s`, `threshold`, cùng trường riêng theo loại:
   - `stuffing_suspect`: khóa theo `src_ip`, `count` = số `username` khác nhau đăng nhập lỗi.
   - `bola_suspect`: khóa theo `token_id`, `count` = số ID đơn hàng khác nhau **không thuộc user** (kể cả không tồn tại) mà token truy cập; kèm `owned_count`.
   - `refresh_reuse`: `family_id`, `user_id`, `src_ip` của request dùng lại.

`src_ip` lấy từ IP mà Nginx thấy (After: Nginx ghi đè `X-Forwarded-For` bằng `$remote_addr`; uvicorn chạy `--proxy-headers --forwarded-allow-ips 172.20.0.0/24`).

## 9. Module phân tích hành vi

- Middleware dùng Redis, cửa sổ trượt. **Chỉ đếm và ghi sự kiện, KHÔNG tự chặn.** Wazuh quyết định phản ứng qua active response.
- Ngưỡng khởi điểm (đặt trong `.env`, sẽ hiệu chỉnh bằng Locust):
  - KB1: ≥ 5 `username` khác nhau đăng nhập lỗi từ một `src_ip` trong 600 giây.
  - KB2: ≥ 5 ID đơn hàng khác nhau không thuộc user, trên một token, trong 300 giây.
- Phát cùng một sự kiện tối đa 1 lần mỗi cửa sổ cho mỗi khóa, tránh làm ngập log.
- Tín hiệu phụ KB1: tổng số đăng nhập lỗi toàn hệ thống (chỉ để cảnh báo). Ngưỡng tạm `50` lần trong `60` giây, hiệu chỉnh bằng Locust.

## 10. Phản ứng (Wazuh active response, việc của Thiện)

- KB1: chặn IP 15 phút bằng file map module `geo` của Nginx rồi reload (KHÔNG dùng iptables INPUT, vì Docker bỏ qua chain này). Wazuh tương quan "đăng nhập thành công từ IP đã bị gắn cờ" → thu hồi phiên của tài khoản đó.
- KB2: thu hồi token qua `/internal/revoke`.
- KB3: API đã tự thu hồi; Wazuh chỉ cảnh báo.

## 11. Kịch bản

- **KB1 – Credential stuffing phân tán**: 500 cặp tài khoản/mật khẩu, mỗi cặp thử 1 lần, qua 20 IP (~25 tài khoản/IP), dưới ngưỡng rate limit. Biến thể: giả mạo `X-Forwarded-For` khi `TRUST_ANY_XFF=on`.
- **KB2 – BOLA**: user hợp lệ dùng ffuf duyệt `/api/orders/{id}`. Biến thể: khai thác `/api/orders/{id}/invoice`.
- **KB3 – Đánh cắp token**:
  - 3a: access token trong URL (`TOKEN_IN_URL=on`), trang tải ảnh từ Kali nên token lộ qua header Referer; Kali phát lại.
  - 3b: refresh token bị lộ (giả định qua log/bản sao lưu); chạy với rotation bật, DPoP tắt, rồi bật DPoP.
- Ngoài phạm vi: scraping, XSS, GraphQL, mobile, học máy, DDoS.

## 12. Dữ liệu mẫu (`backend/scripts/seed.py`)

- `random.seed(2026)` để dữ liệu tái lập được.
- 20 user hợp lệ (mật khẩu mạnh) + 5 user mật khẩu yếu (dễ đoán) cho KB1; 1 admin. Mọi mật khẩu băm Argon2.
- 50 sản phẩm.
- Đơn hàng: ID **số nguyên tăng dần** (KHÔNG dùng UUID, vì KB2 cần dò được ID); mỗi user 3–15 đơn, tổng khoảng 200. ID đan xen giữa các user (không gom theo user) để KB2 phải dò thật.
- Cùng script sinh `attacks/kb1_combos.txt` (500 dòng `username:password`): ~480 cặp không khớp (phần lớn là username không tồn tại), 15 cặp đúng username sai mật khẩu, 5 cặp đúng hoàn toàn (5 user yếu). File này **gitignore**, chỉ commit `seed.py` để sinh lại (seed 2026).
- Ghi mật khẩu rõ của user hợp lệ vào `locust/users.csv` (chỉ dùng trong lab) để Locust đăng nhập; file này cũng gitignore.

## 13. Quy ước

- Ngưỡng, thời gian sống token, khóa bí mật: đọc từ `.env`, không hard-code.
- Mọi lỗ hổng cố ý phải có comment `# INTENTIONAL-VULN (Before)` hoặc `# INTENTIONAL-VULN (KB2 variant)`.
- Viết test pytest cho: kiểm tra quyền sở hữu, rotation phát hiện tái sử dụng, kiểm tra DPoP proof, ghi log đúng định dạng.
- Không commit `.env`, khóa (kể cả cặp khóa EC ký token), dữ liệu log, `attacks/kb1_combos.txt`, `locust/users.csv`.

## 14. Việc tuần 1 (phần của Bảo)

Tuần 1 chạy ở **profile Before**: 4 cờ bảo vệ (`OBJECT_AUTHZ`, `TOKEN_ROTATION`, `DPOP`, `BEHAVIOR_MODULE`) = off; 2 cờ lỗ hổng (`TRUST_ANY_XFF`, `TOKEN_IN_URL`) = on.

1. Repo + `docker-compose.yml` (Nginx, API, PostgreSQL, Redis; 2 mạng như mục 2). Service `api` **không publish cổng 8000** ra host (chỉ Nginx trong cùng mạng frontend gọi tới); chỉ cổng internal 8081 publish trên `127.0.0.1` của App VM.
2. Khung FastAPI với các endpoint ở mục 6 (chưa cần rotation/DPoP thật; theo profile Before ở trên).
3. `logging_json.py` ghi đúng định dạng mục 8 ra `/var/log/minishop/`.
4. `seed.py` theo mục 12.
5. Bản đầu `make_dpop_proof()` + test giải mã lại, xác nhận header có `typ=dpop+jwt` và `jwk` đúng.

Xong khi: `docker compose up` chạy được; từ máy khác gọi `GET /api/products` qua Nginx; log JSON xuất hiện trong `/var/log/minishop/`.

## 15. Quyết định bổ sung cho phần nghiệp vụ (chốt 2026-10-13)

Các quyết định chốt sau khi rà soát thiết kế. Khi mâu thuẫn với mục trên, mục 15 thắng.

### 15.1 Cấu hình

- Thêm `PUBLIC_BASE_URL` trong `.env` (ví dụ `https://minishop.lab`): dùng để dựng `htu` của DPoP và các URL tuyệt đối, vì sau reverse proxy host/scheme mà uvicorn thấy không tin cậy được.

### 15.2 Đăng nhập (`POST /auth/login`)

- Trả về **401 chung chung** cho cả `unknown_user` và `wrong_password` (không lộ tài khoản nào tồn tại), nhưng log `log_type:auth` vẫn ghi `login_result` chính xác (`unknown_user` / `wrong_password` / `locked` / `success`) để module và Wazuh phân biệt được.
- `stuffing_suspect` đếm các lần `unknown_user` + `wrong_password` theo `src_ip`; **loại trừ** `locked` và `success` khỏi phép đếm.

### 15.3 Cookie refresh và logout

- Cookie refresh dùng `Path=/auth` (ghi đè §7 `Path=/auth/refresh`) để gửi được tới cả `/auth/refresh` và `/auth/logout`.
- `POST /auth/logout` **luôn** thu hồi cả family của refresh token, bất kể `TOKEN_ROTATION` on hay off, rồi xóa cookie.

### 15.4 Thu hồi và khóa (stateless JWT)

Access token là JWT stateless nên để thu hồi giữa chừng, mỗi request kiểm tra Redis:
- **jti denylist**: `jti` nằm trong denylist → từ chối.
- **`revoke_after` theo user**: `iat ≤ revoke_after` → từ chối (so sánh theo giây, token cấp trong cùng giây với lệnh thu hồi cũng bị chặn).
- **user bị khóa**: nếu user đang trong trạng thái `locked` → từ chối.
- Lưu `jti → family_id` trong Redis để từ một access token lần ngược ra family khi cần thu hồi.

### 15.5 Endpoint internal

- `POST /internal/revoke` theo `token_id`: thu hồi token đó **và cả family** của nó.
- `POST /internal/revoke` theo `user_id`: đặt `user:revoke_after` = hiện tại (chặn cả access lẫn refresh cấp trước mốc). Active response nên ưu tiên cách này cho thu hồi bền vững (xem `docs/issues-week1.md`).
- `POST /internal/lock`: đặt `user:locked` cho user với TTL = thời gian khóa (mặc định `LOCK_DEFAULT_S=900s`, tự mở khi hết hạn), **và** nâng `revoke_after` lên thời điểm hiện tại (watermark **vĩnh viễn, không TTL** — token cấp trước mốc chết luôn, kể cả sau khi hết khóa).
- Server internal 8081 **không** phát `log_type:request` (tránh lẫn với traffic người dùng); nếu cần audit riêng thì phối hợp với Thiện, ghi kênh khác.

### 15.6 Hành vi ở Before

- Before (`TOKEN_ROTATION=off`): refresh token dùng lại được cho tới khi hết TTL 24h (không phát hiện tái sử dụng) — đúng tinh thần mốc so sánh.

### 15.7 KB3a (token qua URL)

- Khi `TOKEN_IN_URL=on` (Before), đặt header `Referrer-Policy: unsafe-url` để token rò qua `Referer` — đánh dấu `# INTENTIONAL-VULN (Before)`. After tắt cờ, không đặt header này.
- Trang tấn công (trang tải ảnh từ Kali) tạm thời là **HTML tĩnh tối giản**, chưa cần framework.

### 15.8 Log – chi tiết

- File log: `/var/log/minishop/app.json`.
- Trường `path` **loại bỏ query string** (tránh ghi `?access_token=` vào log).
- **Không bao giờ** ghi hash của refresh token vào log.
- Log Nginx: `/var/log/minishop/nginx.json`, `log_type` `"nginx"`, không có query string và referer. `app.json` chỉ chứa 3 `log_type` của §8. Error log Nginx không gửi Wazuh.

### 15.9 BOLA – chi tiết đếm

- `bola_suspect` đếm gộp truy cập ở **cả `/api/orders/{id}` và `/api/orders/{id}/invoice`**, khóa theo `token_id`.
- Admin **bỏ qua** kiểm tra `OBJECT_AUTHZ` và **không** bị tính vào phép đếm BOLA.

### 15.10 DB và seed

- Tạo bảng bằng `Base.metadata.create_all` (không dùng Alembic trong phạm vi đồ án).

### 15.11 Vị trí hàm dùng chung

- `make_dpop_proof()` đặt ở module dùng chung `common/dpop.py` để Locust và script tấn công cùng import.

### 15.12 Vệ sinh repo (ngoài CLAUDE.md, lưu ý khi init)

- Sau `git init`: xác minh `.env`, `deploy/keys/`, `deploy/nginx/certs/`, `deploy/nginx/blocklist.map` đã bị ignore. Lưu ý `*.pdf` trong `.gitignore` sẽ loại luôn `TaiLieu_BaoCao/` — cần ngoại lệ nếu muốn commit báo cáo.
- Sửa comment đầu `docker-compose.yml` cho khớp `docs/lab-setup.md`.
- Active response của Thiện phải **ghi đè `blocklist.map` tại chỗ (cùng inode)** rồi `nginx -s reload`, không tạo file mới.
