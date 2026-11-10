# Dựng lab trên Web Server

Web Server: Ubuntu Server 24.04, External `192.168.50.30`, SOC `10.10.30.11` (CLAUDE.md §2).
Các lệnh dưới đây chạy từ gốc repo trên Web Server.

## 1. File cấu hình `.env`

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # chạy 2 lần
```

Dán 2 giá trị vừa sinh vào `INTERNAL_API_KEY` và `POSTGRES_PASSWORD`. App từ chối khởi động
nếu còn giá trị `CHANGE_ME_...` hoặc ngắn hơn 32 ký tự. `.env` mặc định là profile Before.

`PUBLIC_BASE_URL` phải đúng địa chỉ người dùng mở web (lab: `https://192.168.50.30`; chạy thử trên máy dev:
`https://localhost`), nếu không thì khi `DPOP=on` mọi proof đều sai `htu` và bị 401.

`.env` tạo từ bản `.env.example` cũ sẽ thiếu biến mới: so khóa hai file rồi chép phần thiếu sang (app báo
`Field required` kèm tên biến khi thiếu).

## 2. Khóa ký access token (ES256)

```bash
sudo deploy/gen-keys.sh
```

**Phải chạy bằng `sudo` trên Web Server.** Lý do:

- Compose mount `deploy/keys/` vào `/run/keys` của container ở chế độ read-only.
- App trong container chạy bằng **UID 10001** (không phải root, xem `backend/Dockerfile`).
  Bind mount giữ nguyên chủ sở hữu và mode của file trên Web Server, nên UID 10001 phải đọc được file.
- Có `sudo`, script đặt quyền như sau:

| Đường dẫn | Mode | Chủ sở hữu | Ai đọc được |
|---|---|---|---|
| `deploy/keys/` | `0755` | root | mọi user đi vào được thư mục (cần cho UID 10001) |
| `deploy/keys/jwt_private.pem` | `0400` | `10001:10001` | chỉ app trong container (và root) |
| `deploy/keys/jwt_public.pem` | `0644` | root | mọi user |

Sau khi chạy, user thường trên Web Server không đọc được `jwt_private.pem` nữa. Đây là chủ ý.

Không có `sudo` thì script không `chown` được sang UID 10001, nên đặt private key là `0644` để
container vẫn đọc được và in cảnh báo. Cách này chỉ dùng trên máy dev. Docker Desktop
(Windows/macOS) bỏ qua mode của file khi bind mount, nên ở đó luôn đọc được.

Chạy lại script khi đã có khóa: script hỏi trước khi ghi đè. Khi không có terminal (chạy từ script khác)
thì phải thêm `--force`. Đổi khóa làm mọi access token đang lưu hành mất hiệu lực; khởi động lại API sau khi đổi.

### Lỗi thường gặp

| Log của API khi khởi động | Nguyên nhân | Sửa |
|---|---|---|
| `Không có quyền đọc khóa riêng JWT ... Permission denied` | private key không thuộc UID 10001 (chạy `gen-keys.sh` không `sudo` rồi `chmod 600`, copy khóa từ máy khác, ...) | `sudo deploy/gen-keys.sh --force` hoặc `sudo chown 10001:10001 deploy/keys/jwt_private.pem && sudo chmod 0400 deploy/keys/jwt_private.pem` |
| `Không đọc được khóa riêng JWT ... No such file or directory` | chưa sinh khóa, hoặc compose không mount `deploy/keys` | chạy `sudo deploy/gen-keys.sh`; kiểm tra volume trong `docker-compose.yml` |
| `Khóa công khai ... không khớp khóa riêng` | 2 file thuộc 2 lần sinh khác nhau | `sudo deploy/gen-keys.sh --force` |

## 3. Cert TLS cho Nginx

```bash
deploy/gen-cert.sh                       # SAN: minishop.lab, localhost, 192.168.50.30, 127.0.0.1
deploy/gen-cert.sh --force IP:10.10.30.11   # thêm SAN nếu cần
```

Sinh `deploy/nginx/certs/server.crt` (`0644`) và `server.key` (`0600`). Không cần `sudo`, vì Nginx master
trong container chạy bằng root nên đọc được key `0600`. Cert tự ký: Locust/script dùng `verify=False`
(httpx) hoặc `curl -k`, hoặc cài cert vào trust store của Client và Kali.

## 3b. Blocklist cho Nginx (chặn IP của KB1)

```bash
cp deploy/nginx/blocklist.map.example deploy/nginx/blocklist.map
```

`blocklist.map.example` được commit (chỉ có comment). `blocklist.map` thật đã gitignore vì Wazuh
active response ghi vào nó liên tục (mỗi dòng `<IP> 1;`) rồi chạy `nginx -s reload`; hết 15 phút thì gỡ.
File rỗng/chỉ-comment vẫn hợp lệ. Nếu quên copy, Nginx không khởi động được (thiếu file include).

Compose phải truyền `TRUST_ANY_XFF` và đặt `NGINX_ENVSUBST_FILTER=TRUST_ANY_XFF` cho service nginx
(bước 7): chỉ `${TRUST_ANY_XFF}` trong template được envsubst thay, các `$biến_nginx` khác giữ nguyên.

## 4. Thư mục log

```bash
sudo mkdir -p /var/log/minishop
sudo chown 10001:10001 /var/log/minishop
sudo chmod 0755 /var/log/minishop
```

App (UID 10001) ghi log JSON vào đây; Wazuh agent trên Web Server (chạy root) đọc được.
Đổi đường dẫn bằng `LOG_HOST_DIR` trong `.env`.

Tương tự, `seed.py` trong container ghi `attacks/kb1_combos.txt`, `locust/users.csv` và `locust/staff_users.csv` ra host qua bind
mount (`SEED_OUT_DIR=/srv` → `../attacks`, `../locust`). Hai thư mục này phải cho UID 10001 ghi được:

```bash
sudo mkdir -p attacks locust
sudo chmod 777 attacks locust     # cho UID 10001 (container) ghi; giữ nguyên chủ sở hữu
```

Dùng `chmod 777` chứ **không** `chown 10001` như thư mục log: `attacks/` và `locust/` có file được git
theo dõi, nếu đổi chủ sang UID 10001 thì `git pull` chạy bằng user thường sẽ không ghi được vào đó.
`chmod 777` giữ chủ sở hữu là user host (git chạy tốt) mà vẫn cho container ghi. Trên lab chấp nhận được.
(Docker Desktop/Windows thường ghi được sẵn; bước này là cho Web Server Linux.)

## 5. Chạy Docker Compose

`docker-compose.yml` nằm trong `deploy/`, còn `.env` ở gốc repo. Compose mặc định chỉ tìm `.env`
cạnh file `-f`, nên **phải** chỉ định `--env-file` thì các biến `${LOG_HOST_DIR}`, `${TRUST_ANY_XFF}`,
`${POSTGRES_*}` mới nội suy được. Chạy **từ gốc repo**:

```bash
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
```

- `--env-file .env`: cấp biến cho nội suy trong compose (đường dẫn tính theo thư mục đang đứng).
- `-f deploy/docker-compose.yml`: build context `../backend`, volume `./keys`, `./nginx/...` được tính
  theo thư mục chứa file compose (`deploy/`), nên đúng dù đứng ở gốc repo.
- Service `api` còn tự nạp toàn bộ `.env` qua `env_file: ../.env` (tính theo `deploy/`).

Xem log / dừng:

```bash
docker compose --env-file .env -f deploy/docker-compose.yml ps
docker compose --env-file .env -f deploy/docker-compose.yml logs -f api
docker compose --env-file .env -f deploy/docker-compose.yml down        # thêm -v để xoá cả dữ liệu DB/Redis
```

Đổi Before/After: sửa cờ trong `.env` rồi `up -d` lại. Riêng `TRUST_ANY_XFF` ảnh hưởng cả Nginx
(chọn snippet realip) và API (`forwarded-allow-ips`), nên đổi nó thì khởi động lại cả hai:
`... up -d --force-recreate nginx api`.

## 6. Kiểm tra cổng

Chắc chắn chỉ 443 lộ ra ngoài; 8000 không publish; 8081 chỉ trên loopback (CLAUDE.md §2, §6):

```bash
# Trên Web Server: chỉ thấy :443 (mọi IP) và 127.0.0.1:8081
sudo ss -tlnp | grep -E ':443|:8081|:8000'

# 8000 không được ánh xạ ra host -> lệnh này báo "no port"
docker compose --env-file .env -f deploy/docker-compose.yml port api 8000

# Từ máy khác (Client/Kali): 443 mở, 8000/8081 từ chối hoặc timeout
curl -k https://192.168.50.30/health      # 200
curl    http://192.168.50.30:8000/health  # phải KHÔNG kết nối được
curl    http://192.168.50.30:8081/internal/revoke  # phải KHÔNG kết nối được
```

`GET /health` qua Nginx trả `{"status":"ok"}`. Khung tuần 1 đã có `/auth/*`, `/api/products`,
`/api/orders/{id}` (+`/invoice`), `/api/me`. Sau khi chạy `seed.py`, `GET /api/products` trả danh sách sản phẩm —
đây là mốc 'chạy được' đầy đủ end-to-end (Nginx → API → Postgres).

### 6b. Frontend React

Service `nginx` build từ `frontend/Dockerfile`: stage Node build SPA (Vite), stage cuối là `nginx:1.29-alpine`
chứa sẵn `dist/`. Web Server **không cần cài Node**; `up -d --build` là build luôn frontend. Cấu hình Nginx vẫn mount
từ `deploy/nginx/` nên sửa config không phải build lại image (chỉ `restart nginx`).

- Mở `https://192.168.50.30/` (cert tự ký) → trang sản phẩm; đăng nhập bằng user trong `locust/users.csv`.
- Định tuyến: `/api/`, `/auth/`, `/health`, `/docs`, `/redoc`, `/openapi.json` → API, có `limit_req`
  (`snippets/proxy_api.conf`); mọi đường dẫn khác → SPA, không rate limit. Trong `nginx.json`, request tĩnh có
  `limit_req:""`, request API có `"PASSED"`/`"REJECTED"` — dùng để lọc khi hiệu chỉnh ngưỡng.
- Dev trên máy cá nhân (hot reload, gọi API thật của lab):
  `cd frontend && npm install && VITE_PROXY_TARGET=https://192.168.50.30 npm run dev`.

Tất cả khóa, cert, `.env`, log đều đã gitignore. Không commit chúng.

## 7. Topology, mạng và stack (tham chiếu, CLAUDE.md §2–§3)

| Máy | Hệ điều hành | IP | Ghi chú |
|---|---|---|---|
| Kali | Kali Linux (rolling) | External .10, IP ảo .101–.120 | Tấn công |
| Client | Ubuntu Server 24.04 LTS | External .20 | Locust (traffic hợp lệ) |
| Web Server | Ubuntu Server 24.04 LTS | External .30, SOC .11 | Docker Compose, Wazuh agent 4.14.8 |
| Wazuh Server | OVA chính thức (Wazuh 4.14.8) | SOC .10 | Manager, indexer, dashboard |

- External: `192.168.50.0/24`; SOC: `10.10.30.0/24`.
- Trong Web Server, Docker có 2 mạng:
  - `frontend` `172.20.0.0/24`: Nginx ↔ API.
  - `backend` `172.21.0.0/24`, `internal: true`: API ↔ PostgreSQL, Redis.
- Web Server chỉ mở 443 ra ngoài. API, DB, Redis **không publish cổng** ra ngoài.
- Tất cả các máy đồng bộ giờ bằng chrony. Thời gian trong log dùng **UTC, ISO 8601**.
- `src_ip` lấy từ IP mà Nginx thấy. After: Nginx ghi đè `X-Forwarded-For` bằng `$remote_addr`;
  uvicorn chạy `--proxy-headers --forwarded-allow-ips 172.20.0.0/24`.

**Stack**: Python 3.13 (`python:3.13-slim`), FastAPI, Uvicorn, SQLAlchemy 2, PostgreSQL, Redis.
PyJWT kèm `cryptography` (ký/kiểm JWT, DPoP proof ES256), `argon2-cffi` (băm mật khẩu).
Nginx reverse proxy + phục vụ frontend React. Locust (traffic hợp lệ), ffuf, Burp Suite, script `httpx` (tấn công).
Ghim phiên bản trong `requirements.txt` (gói trực tiếp) và `backend/constraints.txt` (sinh bằng `pip freeze`
trong container `api`) để Before/After tái lập được. Dockerfile cài bằng
`pip install --only-binary=:all: -c constraints.txt -r requirements.txt`.

## 8. Vệ sinh repo (CLAUDE.md §13, §15.12)

- Sau `git init`: xác minh `.env`, `deploy/keys/`, `deploy/nginx/certs/`, `deploy/nginx/blocklist.map` đã bị ignore.
- `*.pdf` trong `.gitignore` sẽ loại luôn `TaiLieu_BaoCao/` — cần ngoại lệ nếu muốn commit báo cáo.
- Comment đầu `docker-compose.yml` phải khớp mục 5 ở trên.
- Active response (Thiện) phải **ghi đè `blocklist.map` tại chỗ (cùng inode)** rồi `nginx -s reload`, không tạo file mới.
- Không commit: `.env`, khóa (kể cả cặp khóa EC ký token), dữ liệu log, `attacks/kb1_combos.txt`, `locust/users.csv`.

## 9. Wazuh decoder (Wazuh Server)

Cấu hình Wazuh nằm trên VM, **không** tự đồng bộ theo git: repo giữ bản gốc ở `deploy/wazuh/`, sửa trên VM thì
chép ngược vào repo.

- Agent Web Server (`/var/ossec/etc/ossec.conf`): `<localfile>` với `log_format json`, `location /var/log/minishop/*.json`
  (đọc cả `app.json` + `nginx.json`).
- Decoder: `deploy/wazuh/minishop_decoder.xml` → dán vào `/var/ossec/etc/decoders/local_decoder.xml` (sao lưu trước).
- Rule: `deploy/wazuh/minishop_rules.xml` → **file riêng** `/var/ossec/etc/rules/minishop_rules.xml` (từ 2026-11-03;
  Wazuh tự đọc mọi `.xml` trong `etc/rules/`). Trước đó khối `<group name="minishop,">` được dán vào
  `local_rules.xml` — lần chuyển đầu phải xóa khối đó khỏi `local_rules.xml`, nếu không sẽ trùng ID. Cập nhật về sau
  chỉ cần chép đè file (lệnh dưới). Rule nền ID 100100–100199. Kiểm ở Phase 3 của `wazuh-logtest`: `id: '100110'` (request), `100120` (auth),
  `100130` (behavior), `100140` (nginx), `100150` (audit, thêm tuần 4). Rule tương quan tuần 3–4 (100200–100299)
  nằm cùng file; KB4: `100260` (đổi role qua admin, level 5) và `100261` (leo quyền qua route khác, level 12).

```bash
sudo cp /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml.bak-$(date +%F)
sudo nano /var/ossec/etc/decoders/local_decoder.xml       # dán 2 khối <decoder name="minishop">
sudo /var/ossec/bin/wazuh-logtest                          # dán 1 dòng app.json + 1 dòng nginx.json
sudo systemctl restart wazuh-manager                       # CHỈ khi logtest Phase 2 có đủ field + srcip
```

```bash
# Cập nhật rule (Web Server: git pull rồi scp deploy/wazuh/minishop_rules.xml sang /tmp/ của Wazuh Server)
cd /var/ossec/etc/rules
sudo cp minishop_rules.xml minishop_rules.xml.bak-$(date +%F)
sudo cp /tmp/minishop_rules.xml minishop_rules.xml
sudo chown wazuh:wazuh minishop_rules.xml && sudo chmod 660 minishop_rules.xml
sudo /var/ossec/bin/wazuh-logtest     # mở PHIÊN MỚI: mỗi phiên chỉ nạp rule lúc khởi động
sudo systemctl restart wazuh-manager
```

- Đúng: Phase 2 có `srcip` **và** `log_type`, `user_id`, `status`, `route`...; trên Discover (`wazuh-archives-*`)
  có `data.log_type`, `data.user_id`... là field riêng (nếu chưa thấy: Index patterns → Refresh field list).
- Decoder lỗi làm manager không khởi động: chép lại file `.bak-*` rồi restart, xem `/var/ossec/logs/ossec.log`.

## 10. Locust — traffic sạch & hiệu chỉnh rate limit (Client)

`locust/locustfile.py`: mỗi user ảo đăng nhập bằng một tài khoản trong `users.csv`, xem sản phẩm/hồ sơ/đơn của
mình, mở chi tiết **đơn của chính mình**, thỉnh thoảng refresh. Không dò ID người khác, không đăng nhập sai.
Mọi user ảo đi ra từ **một IP** (Client `.20`) → chung một bucket `limit_req` (`50r/s burst=100`).

Chuẩn bị (một lần):

```bash
cd ~/DoAnCN && git pull                      # Client cần clone repo (locust/ + common/)
scp mini-shop-vm@192.168.50.30:~/DoAnCN/locust/users.csv locust/   # users.csv do seed sinh trên Web Server
python3 -m venv ~/locust-venv && . ~/locust-venv/bin/activate
pip install -r locust/requirements.txt
pip freeze > locust/constraints.txt          # tiêu chí tuần 2; commit file này
```

Mỗi lần đo: đánh dấu `nginx.json` trên Web Server, chạy Locust trên Client, rồi đếm status phát sinh sau mốc.

```bash
# Web Server — trước khi chạy
N=$(wc -l < /var/log/minishop/nginx.json)
# Client
cd ~/DoAnCN/locust && locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 5m --csv results/u50
# Web Server — sau khi chạy (cùng shell để còn biến N)
tail -n +$((N+1)) /var/log/minishop/nginx.json | grep '"limit_req":"[A-Z]' | grep -o '"status":[0-9]*' | sort | uniq -c
```

- Lệnh cuối chỉ đếm request API (`limit_req` khác rỗng). Đạt: **chỉ có 200/204**, không `429`, không `5xx`.
- Đo 3 mức `-u 20`, `-u 50`, `-u 100`; ghi kết quả (req/s trung bình Locust in cuối + bảng status) vào report tuần.
- **DPoP:** locustfile tự ký proof (mỗi user ảo một khóa, `common/dpop.py`) và dùng scheme theo `token_type`
  server trả, nên chạy được ở cả Before lẫn After. `--host` phải **trùng `PUBLIC_BASE_URL`** của server (htu).
- **Hiệu chỉnh ngưỡng module hành vi** (`BEHAVIOR_MODULE=on`, điểm 5 tuần 4): thêm `--typo-rate <0..1>` (xác suất
  một lần đăng nhập gõ sai mật khẩu 1 lần trước) và `--relogin-weight <w>` (đăng xuất/đăng nhập lại rải suốt lượt
  chạy). Sau mỗi lượt đếm sự kiện phát sinh sau mốc — mọi sự kiện ở đây đều là **báo động nhầm**:

  ```bash
  M=$(wc -l < /var/log/minishop/app.json)      # trước khi chạy
  locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 5m --typo-rate 0.1 --relogin-weight 1
  tail -n +$((M+1)) /var/log/minishop/app.json | grep '"log_type":"behavior"' | grep -o '"event_type":"[a-z_]*"' | sort | uniq -c
  ```

  Từ 2026-11-10 `stuffing_suspect` chỉ đếm username **không tồn tại**, nên nguồn báo nhầm của nó là người gõ sai
  **username**: thêm `--username-typo-rate <0..1>`. Một lượt chạy trả lời cho mọi giá trị ngưỡng nếu phân tích
  bằng cửa sổ trượt thay vì đếm sự kiện (lượt chạy phải ≥ 11 phút để phủ trọn một cửa sổ 600 s):

  ```bash
  date -u +%FT%TZ                                # Web Server, trước khi chạy → <MỐC>
  locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 11m --username-typo-rate 0.02 --relogin-weight 0.1
  python3 locust/analyze_login_fp.py --since <MỐC> --src-ip 192.168.50.20     # Web Server, sau khi chạy
  ```

  Giữa hai lượt phải chờ hết cửa sổ (600 s) hoặc xóa bộ đếm: `docker compose ... exec redis redis-cli --scan --pattern 'behavior:*' | xargs -r docker compose ... exec -T redis redis-cli DEL`.
- Ràng buộc KB1: mỗi IP tấn công ~25 request, thấp hơn `burst=100` → không bị baseline chặn miễn là không hạ
  `burst` dưới ~25. Chỉ đổi `rate`/`burst` (`deploy/nginx/templates/default.conf.template`) nếu mức tải thường bị 429.
