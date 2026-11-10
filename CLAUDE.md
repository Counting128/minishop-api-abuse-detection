# CLAUDE.md – Đồ án: Phát hiện lạm dụng API và đánh cắp token dựa trên phân tích hành vi

File này là **chỉ mục + quyết định cốt lõi** của dự án; chi tiết từng mảng nằm trong `docs/` (§7).
Tuân theo đúng các quyết định ĐÃ CHỐT; nếu thấy cần thay đổi, **hỏi lại thay vì tự đổi**.

## 1. Tổng quan

- Đồ án chuyên ngành (10 tuần), nhóm 2 người:
  - **Trần Gia Bảo**: backend FastAPI, cơ chế token (rotation, DPoP), phân quyền đối tượng, log JSON, endpoint internal, frontend React.
  - **Bùi Quang Thiện**: lab VMware, Docker Compose, Wazuh (decoder/rule/active response), module phân tích hành vi, script tấn công, Locust.
  - **Kịch bản KB1–KB4** (viết script, chạy trên lab, chụp kết quả): **không chia theo người, ai làm cũng được** (chốt 2026-11-01).
- Sản phẩm: một **mini shop** (đăng ký/đăng nhập; xem/thêm/sửa/xóa sản phẩm và đơn hàng; hồ sơ) với 4 role
  `customer` / `staff` / `manager` / `admin` (`docs/authz.md`), cố ý có lỗ hổng ở **Before**, được bảo vệ ở
  **After**. Đánh giá theo **Before → Security Control → After** trên 4 kịch bản (KB1–KB4).
- Hướng tiếp cận: phát hiện hành vi **theo tài khoản/token ngay trong ứng dụng** (OWASP AppSensor) + xoay vòng refresh token có phát hiện tái sử dụng (RFC 9700) + DPoP (RFC 9449), đẩy về Wazuh để tương quan và phản ứng tự động.
- **Định vị (chống "hiện trường giả")**: lõi phòng thủ là bốn control **mang tính quyết định**, không bypass được bằng cách đổi tham số phía attacker — `OBJECT_AUTHZ` (so quyền sở hữu), `PROPERTY_AUTHZ` (chỉ nhận trường được phép sửa), `TOKEN_ROTATION` (phát hiện tái sử dụng → khai tử family), `DPOP` (gắn token với khóa client). Các cờ Before/After chỉ là **bàn thử nghiệm** để trình diễn, không phải sản phẩm. Tầng **phát hiện hành vi theo ngưỡng** (behavior + Wazuh) là **defense-in-depth, evadable theo bản chất** (low-and-slow, rải IP, pacing dưới ngưỡng) — phải **thừa nhận giới hạn và tự demo bypass** trong báo cáo, không trình bày như rào chặn tuyệt đối; ngưỡng phải **hiệu chỉnh từ baseline Locust**, không bịa số cho vừa kịch bản.

## 2. Build / Test / Run

Chạy từ **gốc repo**. `.env` ở gốc repo, compose ở `deploy/` → luôn kèm `--env-file .env`.

```bash
# Chuẩn bị một lần trên Web Server: khóa ES256 (sudo) + cert TLS — chi tiết docs/lab-setup.md
sudo deploy/gen-keys.sh
deploy/gen-cert.sh

# Chạy stack (profile theo .env; mặc định là Before)
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build

# Seed dữ liệu mẫu (trong container api) → tạo attacks/kb1_combos.txt + locust/users.csv + locust/staff_users.csv
# DB tạo trước §16 (đổi role, thêm products.is_active) phải thêm --reset (DROP + tạo lại bảng)
docker compose --env-file .env -f deploy/docker-compose.yml exec api python -m scripts.seed

# Test backend
cd backend && pytest

# E2E toàn stack qua Nginx (stack đang chạy, sau seed; đọc cờ .env để tự tính kết quả mong đợi)
python backend/tests/e2e/run_e2e.py [--base https://<IP> --log-dir /var/log/minishop]
# UI bằng trình duyệt thật (pip install -r backend/tests/e2e/requirements-ui.txt)
python backend/tests/e2e/run_ui.py && python backend/tests/e2e/run_ui_refresh_race.py
```

Đổi Before/After: sửa cờ trong `.env` rồi `up -d` lại. `TRUST_ANY_XFF` và `TOKEN_IN_URL` ảnh hưởng cả Nginx lẫn API
(realip / Referrer-Policy `/kb3a/`) nên đổi chúng thì `up -d --force-recreate nginx api`. Toàn bộ thao tác vận hành
(khóa, cert, blocklist, log, kiểm cổng): `docs/lab-setup.md`.

## 3. Cấu trúc repo

```
backend/
  app/
    main.py            # tạo app (8000 + internal 8081), middleware
    run.py             # chạy 2 uvicorn trong 1 process
    config.py          # đọc .env: cờ Before/After, ngưỡng, secret, khóa ES256
    models.py          # SQLAlchemy models
    db.py
    auth.py            # login/register/refresh/logout, get_current_user, require_role
    security.py        # JWT ES256, refresh/family, rotation, thu hồi/khóa (Redis)
    dpop.py            # kiểm DPoP proof phía server (RFC 9449)
    behavior.py        # module phân tích hành vi (Thiện, tuần 3): đếm Redis sorted set → log behavior
    logging_json.py    # ghi log JSON
    routers/           # products, orders, me, admin, internal, schemas
  scripts/seed.py      # dữ liệu mẫu + danh sách KB1
  tests/
frontend/              # React + Vite SPA, menu theo role (docs/authz.md); Dockerfile build ra image Nginx
  public/kb3a/         # trang nạn nhân KB3a (tĩnh, phục vụ tại /kb3a/)
common/dpop.py         # make_dpop_proof + DPoPKey (Locust & script tấn công dùng chung)
deploy/
  docker-compose.yml
  nginx/               # template + snippet realip on/off (TRUST_ANY_XFF) + referrer on/off (TOKEN_IN_URL, /kb3a/) + proxy_api (rate limit chỉ cho API), geo map chặn IP, certs/
  keys/                # cặp khóa EC ký token (gitignore)
  wazuh/               # bản gốc decoder/rule Wazuh (cài tay lên Wazuh Server, docs/lab-setup.md §9)
  gen-keys.sh gen-cert.sh
attacks/               # script tấn công: kb3a_collector.py (committed); kb1_combos.txt sinh ra (gitignore)
locust/                # traffic hợp lệ (users.csv gitignore)
docs/                  # xem §7
.env.example           # KHÔNG commit .env
```

## 4. Cờ cấu hình Before/After

Before/After chuyển bằng cờ trong `.env`, **không** đổi bằng nhánh Git hay sửa code.

| Cờ | Before | After | Tác dụng |
|---|---|---|---|
| `OBJECT_AUTHZ` | off | on | Kiểm tra quyền sở hữu ở `GET /api/orders/{id}` |
| `PROPERTY_AUTHZ` | off | on | `PATCH /api/me` chỉ nhận `full_name`, `email` (KB4 – mass assignment) |
| `TOKEN_ROTATION` | off | on | Xoay vòng refresh token, phát hiện tái sử dụng |
| `DPOP` | off | on | Bắt buộc DPoP proof, token gắn với khóa client |
| `BEHAVIOR_MODULE` | off | on | Bật module đếm hành vi và ghi sự kiện |
| `TRUST_ANY_XFF` | on | off | Before: Nginx tin mọi `X-Forwarded-For` và uvicorn tin mọi proxy |
| `TOKEN_IN_URL` | on | off | Before: chấp nhận access token qua query string `?access_token=` |

Ngoài ra ở Before: tắt luật tùy chỉnh và active response trên Wazuh. KB3b chạy thêm trạng thái trung gian:
`TOKEN_ROTATION=on`, `DPOP=off`.

## 5. API (contract)

API chạy **2 server uvicorn trong một container** (một process): chính ở `8000` (có `--proxy-headers`),
internal ở `8081`. Service `api` **không publish `8000`** ra host (chỉ Nginx gọi tới); chỉ `8081` publish trên
`127.0.0.1` Web Server. Chi tiết token/internal: `docs/token-design.md`.

| Endpoint | Ghi chú |
|---|---|
| `POST /auth/login` | Trả access token; refresh token đặt trong cookie |
| `POST /auth/refresh` | Đổi refresh token (rotation khi bật) |
| `POST /auth/logout` | Thu hồi family của refresh token |
| `GET /api/products` | Công khai |
| `GET /api/orders/{id}` | Kiểm tra quyền khi `OBJECT_AUTHZ=on` |
| `GET /api/orders/{id}/invoice` | **CỐ Ý không kiểm quyền ở cả hai trạng thái** (biến thể KB2). Ghi chú rõ trong code |
| `GET /api/me` | Hồ sơ của chính user |
| `GET /api/me/orders` | Danh sách đơn **của chính user**, luôn lọc theo user ở cả hai trạng thái (cho frontend; không thuộc kịch bản) |
| `GET /health` | |
| `POST /internal/revoke`, `POST /internal/lock` | Chỉ cổng 8081, bắt buộc `X-Internal-Key`; cho script active response |

**Endpoint mở rộng (§16, 2026-10-24; backend + frontend xong)** — role được phép và luật nghiệp vụ: `docs/authz.md` §16.3.

| Endpoint | Ghi chú |
|---|---|
| `POST /auth/register` | Công khai; luôn tạo `customer`, schema nghiêm ở cả hai trạng thái |
| `POST/PUT/DELETE /api/products[/{id}]` | manager, admin; DELETE là soft delete |
| `PATCH /api/me` | **KB4**: Before nhận mọi trường (leo quyền qua `role`), After chỉ `full_name`, `email` |
| `POST /api/orders`, `POST /api/orders/{id}/cancel` | customer; giá do server tính; hủy chỉ đơn của mình khi `pending` |
| `GET /api/orders`, `PATCH /api/orders/{id}/status` | staff, manager, admin; trạng thái chỉ đi tiến |
| `GET /api/admin/users`, `PATCH /api/admin/users/{id}/role` | admin; đường hợp lệ duy nhất để đổi role |

Từ §16, `GET /api/orders/{id}` khi `OBJECT_AUTHZ=on` cho phép chủ đơn **hoặc** staff/manager/admin.

App chính để nguyên `/docs`, `/redoc`, `/openapi.json` bật mặc định (không thuộc kịch bản nào, không ảnh hưởng
số liệu). Báo cáo phần hardening sẽ nhắc việc tắt chúng ở môi trường thật.

Nginx chỉ proxy `/api/`, `/auth/`, `/health`, `/docs`, `/redoc`, `/openapi.json` sang API (có `limit_req`);
mọi đường dẫn khác là frontend React tĩnh (SPA fallback `index.html`, không rate limit).

## 6. Quy ước

- Ngưỡng, thời gian sống token, khóa bí mật: **đọc từ `.env`, không hard-code**.
- Mọi lỗ hổng cố ý phải có comment `# INTENTIONAL-VULN (Before)` hoặc `# INTENTIONAL-VULN (KB2 variant)`.
- **Phân quyền** (`docs/authz.md` §16.2): quyền chức năng bằng `require_role(...)` deny-by-default (sai role
  → 403); quyền đối tượng trong handler (sai → 404); **role đọc từ DB, không đặt trong JWT**; giá/tổng tiền
  luôn do server tính.
- Viết test pytest cho: kiểm quyền sở hữu, ma trận role (mỗi endpoint × mỗi role), mass assignment, rotation phát hiện tái sử dụng, kiểm DPoP proof, log đúng định dạng.
- **Log**: không bao giờ ghi mật khẩu, token đầy đủ, cookie, hay hash refresh token — chỉ ghi `token_id` (jti).
  Ghi ra `/var/log/minishop/` (bind mount), mỗi sự kiện một dòng JSON, thời gian UTC ISO 8601.
- Không commit: `.env`, khóa (kể cả cặp khóa EC ký token), dữ liệu log, `attacks/kb1_combos.txt`, `locust/users.csv`, `locust/staff_users.csv`.

## 7. Chỉ mục `docs/`

| Mảng | File |
|---|---|
| Lab, mạng, stack, lệnh vận hành, Wazuh decoder, vệ sinh repo | `docs/lab-setup.md` |
| Token: access/refresh/rotation/DPoP/thu hồi/internal, luồng refresh frontend (§7, §15.1, §15.3–§15.7, §15.11) | `docs/token-design.md` |
| Định dạng log JSON — `app.json` (cả `audit`), `nginx.json` (§8, §15.8, §16.6) | `docs/log-format.md` |
| Module phân tích hành vi: đếm, ngưỡng (§9, §15.2, §15.9) | `docs/behavior-module.md` |
| Phản ứng Wazuh / active response (§10) | `docs/wazuh-response.md` |
| Role, ma trận quyền, luật nghiệp vụ, KB4 (§16, chốt 2026-10-24) | `docs/authz.md` |
| Kịch bản KB1/KB2/KB3/KB4 (§11, §15.7, §16.6) | `docs/scenarios.md` |
| Dữ liệu mẫu seed (§12, §15.10) | `docs/seed-data.md` |
| Báo cáo tuần 1: đã/chưa làm, bàn giao & việc treo (§14) | `docs/report-week1.md` |
| Báo cáo tuần 2: kế hoạch, trạng thái & số liệu chốt | `docs/report-week2.md` |
| Báo cáo tuần 3: phần web xong + E2E Before→After | `docs/report-week3.md` |
| Báo cáo tuần 4: 10 điểm tồn từ tuần 3, trạng thái lab khi dừng (bắt đầu 2026-11-02) | `docs/report-week4.md` |
| Báo cáo tuần 5: công cụ đo, ma trận kịch bản × trạng thái trên lab (Before / chỉ phát hiện / KB3b trung gian / After), E2E lab (bắt đầu 2026-11-09) | `docs/report-week5.md` |
| Báo cáo tuần 6: hiệu chỉnh ngưỡng, lách ngưỡng, 3 quyết định chốt 2026-11-10, điểm mở, chuẩn bị đo định lượng (bắt đầu 2026-11-16, một phần làm sớm) | `docs/report-week6.md` |

> Các mục §15 (quyết định bổ sung chốt 2026-10-13) đã được **gộp vào đúng doc chủ đề** ở trên; khi mâu thuẫn,
> quyết định trong doc chủ đề (có đánh số §15.x gốc) là bản sau cùng, thắng mô tả cũ.
> Các mục §16 (mở rộng role + CRUD sau feedback GVHD, chốt 2026-10-24) nằm trong `docs/authz.md`.

## 8. Knowledge graph (graphify) — xem graph TRƯỚC khi đọc lại cả repo

`graphify-out/` (chỉ có trên máy đã build, không commit) chứa knowledge graph của toàn repo: code (AST) + docs
(semantic), 73 community đã đặt tên. Khi cần hiểu flow / tìm code liên quan, **dùng graph trước**, chỉ mở file
nguồn ở đúng vị trí graph chỉ ra thay vì đọc lần lượt cả repo:

1. Đọc `graphify-out/GRAPH_REPORT.md` (community, god node, cầu nối) để định hướng.
2. Hỏi graph — mỗi node có `src=<file> loc=L<dòng>`:
   - `graphify query "<câu hỏi>" [--budget 2000]` — BFS ngữ cảnh rộng (thêm `--dfs` để lần một đường)
   - `graphify path "<A>" "<B>"` — đường ngắn nhất giữa hai khái niệm (vd `"refresh()" "revoke_family()"`)
   - `graphify explain "<node>"` — một node và các láng giềng
3. Graph có thể cũ: khi kết quả lệch với code thì **code thắng**. Sau khi sửa code/docs đáng kể, chạy
   `/graphify . --update` (chỉ trích xuất lại file đổi). `graph.html` để xem trực quan trên trình duyệt.

Trên Windows, đặt `PYTHONIOENCODING=utf-8` trước lệnh `graphify` (tên file/nhãn tiếng Việt). Trang
`frontend/public/kb3a/index.html` hiện chưa có node semantic (lần trích xuất đầu bị dừng); `--update` sẽ thử lại.
