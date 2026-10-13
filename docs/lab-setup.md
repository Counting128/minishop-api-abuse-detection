# Dựng lab trên App VM

App VM: Ubuntu Server 24.04, External `192.168.50.30`, SOC `10.10.30.11` (CLAUDE.md §2).
Các lệnh dưới đây chạy từ gốc repo trên App VM.

## 1. File cấu hình `.env`

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # chạy 2 lần
```

Dán 2 giá trị vừa sinh vào `INTERNAL_API_KEY` và `POSTGRES_PASSWORD`. App từ chối khởi động
nếu còn giá trị `CHANGE_ME_...` hoặc ngắn hơn 32 ký tự. `.env` mặc định là profile Before.

## 2. Khóa ký access token (ES256)

```bash
sudo deploy/gen-keys.sh
```

**Phải chạy bằng `sudo` trên App VM.** Lý do:

- Compose mount `deploy/keys/` vào `/run/keys` của container ở chế độ read-only.
- App trong container chạy bằng **UID 10001** (không phải root, xem `backend/Dockerfile`).
  Bind mount giữ nguyên chủ sở hữu và mode của file trên App VM, nên UID 10001 phải đọc được file.
- Có `sudo`, script đặt quyền như sau:

| Đường dẫn | Mode | Chủ sở hữu | Ai đọc được |
|---|---|---|---|
| `deploy/keys/` | `0755` | root | mọi user đi vào được thư mục (cần cho UID 10001) |
| `deploy/keys/jwt_private.pem` | `0400` | `10001:10001` | chỉ app trong container (và root) |
| `deploy/keys/jwt_public.pem` | `0644` | root | mọi user |

Sau khi chạy, user thường trên App VM không đọc được `jwt_private.pem` nữa. Đây là chủ ý.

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
(httpx) hoặc `curl -k`, hoặc cài cert vào trust store của Client VM và Kali.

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

App (UID 10001) ghi log JSON vào đây; Wazuh agent trên App VM (chạy root) đọc được.
Đổi đường dẫn bằng `LOG_HOST_DIR` trong `.env`.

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
# Trên App VM: chỉ thấy :443 (mọi IP) và 127.0.0.1:8081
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

Tất cả khóa, cert, `.env`, log đều đã gitignore. Không commit chúng.
