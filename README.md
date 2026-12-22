# Phát hiện lạm dụng API và đánh cắp token dựa trên phân tích hành vi

Đồ án chuyên ngành, ngành An toàn thông tin, HUTECH. GVHD: ThS. Đinh Huỳnh Tuệ Tuệ.
Nhóm: Bùi Quang Thiện, Trần Gia Bảo.

Nhóm tự làm một **mini shop** (FastAPI + React) cố ý có lỗ hổng, rồi tấn công cùng một kịch bản ở hai trạng thái:

- **Before:** tắt các lớp bảo vệ để thấy lỗ hổng.
- **After:** bật bảo vệ trong ứng dụng, cùng với phát hiện hành vi và phản ứng tự động qua Wazuh.

Before và After chỉ khác nhau ở các cờ trong `.env`, không đổi code hay nhánh Git.

> ⚠️ Repo này có lỗ hổng cố ý và script tấn công. Chỉ chạy trong lab cô lập, không triển khai ra Internet.

## Hai lớp phòng thủ

| Lớp | Thành phần | Tính chất |
|---|---|---|
| Control trong ứng dụng | Kiểm tra quyền sở hữu đơn, giới hạn trường được sửa, xoay vòng refresh token, DPoP (RFC 9449) | Quyết định đúng/sai trên từng request, không lách được bằng cách đổi tham số |
| Phát hiện và phản ứng | Module hành vi đếm bằng Redis → log JSON → Wazuh cảnh báo → chặn IP, khóa tài khoản | Phản ứng trong vài giây nhưng lách được (đi chậm, rải IP), nên chỉ là lớp bổ sung |

## Kịch bản và kết quả

| KB | Tấn công | Before | After | Thứ chặn |
|---|---|---|---|---|
| KB1 | Dò mật khẩu hàng loạt (credential stuffing) | Mất 5 tài khoản | Mất 1, rồi IP bị chặn | Phát hiện + chặn IP |
| KB2 | Đổi số đơn để xem đơn người khác (BOLA) | Lộ 20/20 đơn | 404, tài khoản bị khóa | `OBJECT_AUTHZ` |
| KB3a | Quảng cáo độc hại trộm access token | Dùng lại được | 401 | `DPOP` |
| KB3b | Dùng lại refresh token bị trộm | Dùng lại được | 401 | `TOKEN_ROTATION`, `DPOP` |
| KB4 | Tự gửi `role=admin` khi sửa hồ sơ (mass assignment) | Thành admin | 422 | `PROPERTY_AUTHZ` |

`GET /api/orders/{id}/invoice` **cố ý không kiểm tra quyền ở cả hai trạng thái**, để thử trường hợp lập trình viên bỏ sót. Lúc đó lớp phát hiện vẫn cảnh báo và khóa tài khoản đang dò đơn.

Số liệu đo đầy đủ nằm trong báo cáo cuối kỳ (`reports/`) và các báo cáo tuần (`docs/report-week*.md`).

## Kiến trúc lab

| Máy | Địa chỉ | Vai trò |
|---|---|---|
| Kali | `192.168.50.10` | Chạy script tấn công, Burp Suite, máy thu token của KB3a |
| Client | `192.168.50.20` | Người dùng thật, Locust tạo traffic hợp lệ |
| Web Server | `192.168.50.30` (SOC `10.10.30.11`) | Docker Compose: Nginx, API, PostgreSQL, Redis; Wazuh agent |
| Wazuh Server | Mạng SOC `10.10.30.0/24` | Decoder, luật, active response |

Trên Web Server, Nginx là cổng duy nhất mở ra ngoài (HTTPS, có giới hạn tốc độ). API chạy hai cổng: `8000` chỉ Nginx gọi tới, `8081` (internal) chỉ mở trên `127.0.0.1` cho script active response.

## Chạy nhanh

Chạy từ gốc repo, trên Web Server. Chi tiết từng bước: [`docs/lab-setup.md`](docs/lab-setup.md).

```bash
cp .env.example .env              # sửa INTERNAL_API_KEY, POSTGRES_PASSWORD, PUBLIC_BASE_URL
sudo deploy/gen-keys.sh           # cặp khóa ES256 ký token
deploy/gen-cert.sh                # cert TLS tự ký cho Nginx

docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
docker compose --env-file .env -f deploy/docker-compose.yml exec api python -m scripts.seed
```

Mở `https://192.168.50.30/`, đăng nhập bằng tài khoản trong `locust/users.csv` (seed sinh ra).

**Đổi Before ↔ After:** sửa cờ trong `.env` rồi chạy lại `up -d`. Đổi `TRUST_ANY_XFF` thì thêm `--force-recreate nginx api`.

| Cờ | Before | After | Tác dụng |
|---|---|---|---|
| `OBJECT_AUTHZ` | off | on | Kiểm tra quyền sở hữu ở `GET /api/orders/{id}` |
| `PROPERTY_AUTHZ` | off | on | `PATCH /api/me` chỉ nhận `full_name`, `email` |
| `TOKEN_ROTATION` | off | on | Xoay vòng refresh token, phát hiện dùng lại |
| `DPOP` | off | on | Token gắn với khóa của client |
| `BEHAVIOR_MODULE` | off | on | Đếm hành vi, ghi sự kiện cho Wazuh |
| `TRUST_ANY_XFF` | on | off | Before tin mọi header `X-Forwarded-For` |

Luật Wazuh và script phản ứng nằm trong `deploy/wazuh/`, cài tay lên Wazuh Server theo `docs/lab-setup.md` §9.

## Kiểm thử

```bash
cd backend && pytest                                   # unit + tích hợp
python backend/tests/e2e/run_e2e.py --base https://192.168.50.30   # E2E qua Nginx, cần stack đang chạy và đã seed
```

## Script tấn công (`attacks/`)

| Script | Dùng cho |
|---|---|
| `kb1_stuffing.py` | KB1, thêm `--xff-ips` để thử lách bằng giả IP |
| `kb2_bola.py` | KB2, quét `/api/orders/{id}` và `/invoice` |
| `kb3a_collector.py` | KB3a, máy thu token chạy trên Kali |
| `kb3b_refresh_reuse.py` | KB3b, dùng lại refresh token |
| `kb4_mass_assignment.py` | KB4, gửi `role=admin` |
| `burp_dpop.py` | Tạo chữ ký DPoP để dán vào Burp Repeater khi `DPOP=on` |
| `measure.py`, `eval_wazuh.py` | Đo Before/After nhiều lượt, đối chiếu cảnh báo Wazuh |

Các script KB thêm `--dpop` khi chạy ở After. Phần quảng cáo độc hại của KB3a nằm trong `frontend/src/kb3a/`, chỉ bật khi mở trang bằng `?kb3a`.

## Cấu trúc repo

```
backend/    FastAPI: auth, token, DPoP, phân quyền, module hành vi, log JSON, test
frontend/   React + Vite, menu theo 4 role (customer, staff, manager, admin)
common/     Tạo DPoP proof, dùng chung cho Locust và script tấn công
deploy/     Docker Compose, Nginx, sinh khóa/cert, luật và script Wazuh
attacks/    Script tấn công và đo
locust/     Traffic hợp lệ, hiệu chỉnh ngưỡng
docs/       Tài liệu thiết kế và báo cáo tuần
reports/    Báo cáo, slide, video demo
```

## Tài liệu

| Chủ đề | File |
|---|---|
| Dựng lab, vận hành | [`docs/lab-setup.md`](docs/lab-setup.md) |
| Token, rotation, DPoP | [`docs/token-design.md`](docs/token-design.md) |
| Role và ma trận quyền | [`docs/authz.md`](docs/authz.md) |
| Module hành vi, ngưỡng | [`docs/behavior-module.md`](docs/behavior-module.md) |
| Phản ứng Wazuh | [`docs/wazuh-response.md`](docs/wazuh-response.md) |
| Định dạng log | [`docs/log-format.md`](docs/log-format.md) |
| Kịch bản KB1–KB4 | [`docs/scenarios.md`](docs/scenarios.md) |
| Dữ liệu seed | [`docs/seed-data.md`](docs/seed-data.md) |

## Không commit

`.env`, cặp khóa trong `deploy/keys/`, log, `attacks/kb1_combos.txt`, `locust/users.csv`, `locust/staff_users.csv`.
