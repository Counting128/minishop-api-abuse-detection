# Báo cáo tuần 5

> **Đây là báo cáo sống của tuần 5.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Đầu tuần file này là **kế hoạch + tiêu chí**; cập nhật dần trạng thái từng mục trong tuần. Bắt đầu: **2026-11-09**.

## 1. Mục tiêu tuần

Theo đề cương (`reports/Phieu_Mau/DeCuong_DaSua.pdf`, mục 4), tuần 5–6 là **module phân tích hành vi và luật
Wazuh**. Phần cài đặt của mảng này đã xong sớm (tuần 3–4), nên hai tuần này dùng để **làm cho tầng phát hiện đứng
được trước số đo**, chia đôi (chốt 2026-11-10):

- **Tuần 5 (file này): kiểm chứng trên lab.** Công cụ đo + script chạy được ở After; mọi kịch bản chạy đủ các
  trạng thái trên lab có Wazuh, kèm ảnh minh chứng; E2E trên lab ở cả ba trạng thái.
- **Tuần 6 (`docs/report-week6.md`): hiệu chỉnh và giới hạn.** Ngưỡng có căn cứ từ traffic hợp lệ, tự demo cách
  lách, chốt các điểm lệch đề cương, chuẩn bị đo định lượng. Active response (tuần 7) và số liệu 10 lượt
  (tuần 8–9) cũng theo dõi ở file tuần 6 trở đi.

Một phần việc của tuần 6 đã làm sớm trong ngày 2026-11-10 vì lab đang sẵn trạng thái; ngày thực tế vẫn ghi đúng
ở `report-week6.md`.

**Trạng thái xuất phát (cuối tuần 4, commit `cfbc773`, 2026-11-03):** trong 12 điểm của `report-week4.md` đã đóng
1, 2, 3, 10, 12; còn mở 4, 5, 6, 7, 8, 9, 11. Luật 100200–100261 đã cài trên Wazuh Server. App VM `.env` đang ở
trạng thái lai (xem `report-week4.md` §3) — đặt lại trước khi chạy.

## 2. Kế hoạch cụ thể

Số trong ngoặc là điểm tương ứng ở `report-week4.md` §2. "Dev" = làm được trên máy dev (không có Wazuh);
"Lab" = phải chạy trên 4 VM.

### A. Công cụ đo (Dev) — làm trước, vì B–E đều cần

- [x] **A1. Locust ký DPoP** (TODO cũ ở `locust/locustfile.py`): mỗi user ảo một khóa, scheme theo `token_type`
  → một file chạy được cả Before lẫn After. `--host` phải trùng `PUBLIC_BASE_URL`.
- [x] **A2. Locust có hành vi dễ nhầm** (đề cương mục 3.4): `--typo-rate` (gõ sai mật khẩu 1 lần trước khi gõ
  đúng) và `--relogin-weight` (đăng xuất/đăng nhập lại rải suốt lượt chạy). Mọi user ảo vốn chung một IP = giả lập
  NAT. Cách đo: `docs/lab-setup.md` §10.
- [x] **A3. Script tấn công chạy được ở After đầy đủ (`DPOP=on`)**: thêm `--dpop` cho `kb1_stuffing.py`,
  `kb2_bola.py`, `kb4_mass_assignment.py` (KB3b đã có từ tuần 4). Lý do: xem §5.1.
- [x] **A4. KB1 biến thể phân tán**: `--xff-ips N` giả N IP nguồn qua `X-Forwarded-For` (đề cương: 20 IP,
  ~25 tài khoản/IP). Dùng luôn cho demo lách ngưỡng (`report-week6.md` mục B).
- [x] **A5. Test cho A3**: `backend/tests/test_kb_scripts_dpop.py` (7 test).

### B. Ba trạng thái kiểm thử (điểm 4) — Dev chạy thử, Lab chạy thật

Mỗi kịch bản chạy ở: **Before** (tắt hết, kể cả `BEHAVIOR_MODULE` và luật tùy chỉnh) / **Chỉ phát hiện**
(`BEHAVIOR_MODULE=on`, 4 control quyết định off) / **After** (bật hết). KB3b thêm trạng thái trung gian
`TOKEN_ROTATION=on, DPOP=off`.

- [x] B1. Chạy thử đủ ma trận trên máy dev (kết quả §4.2).
- [x] B2. Chạy lại trên lab, có Wazuh: mỗi ô ghi kết quả tấn công + rule ID + level của cảnh báo.
  - [x] Before thuần trên lab (2026-11-10, luật `minishop_rules.xml` gỡ khỏi Wazuh; ảnh `reports/Tuan5/screenshots/B1_*`):
    KB1 `--xff-ips 20` chiếm 5/500 trong 76,8 s (log: 21 `src_ip`, 480 `unknown_user`, 15 `wrong_password`);
    KB2 đọc 20/20 đơn + 20 invoice; KB3b phát lại refresh cũ 200; KB4 `customer` → `admin` (audit `role_change`,
    route `/api/me`). Phía phòng thủ: **0** sự kiện `behavior`, **0** cảnh báo Wazuh nhóm `minishop`.
    KB3a (ảnh `B1b_*`): `/kb3a/` trả `Referrer-Policy: unsafe-url`; trình duyệt nạn nhân (Chrome qua SOCKS) mở URL kèm
    `?access_token=` của `vy` → collector trên Kali nhận nguyên token trong Referer, phát lại `GET /api/me` → 200.
  - [x] Chỉ phát hiện trên lab (2026-11-10, `BEHAVIOR_MODULE=on`, 4 control off, luật Wazuh bật; ảnh `B2_*`). Tấn công
    vẫn thành công như Before (KB1 5/500 trong 64,5 s từ một IP; KB2 20 đơn; KB4 lên `admin`), nhưng có cảnh báo:

    | Kịch bản | Sự kiện trong `app.json` (UTC) | Cảnh báo Wazuh (UTC) | Rule / level | Trễ log → cảnh báo |
    |---|---|---|---|---|
    | KB1 theo IP | `stuffing_suspect` 12:02:39.279 | 12:02:40.976 | 100210 / 10 | 1,7 s |
    | KB1 toàn hệ thống | `login_fail_global` 12:02:45.160 | 12:02:46.974 | 100211 / 8 | 1,8 s |
    | KB2 | `bola_suspect` 12:04:36.932 | 12:04:36.999 | 100220 / 10 | 0,07 s |
    | KB4 | audit `role_change` 12:05:03.737 | 12:05:04.990 | 100261 / 12 | 1,3 s |

    Một lượt chạy, chưa phải số liệu định lượng (đo 10 lượt: tuần 8–9, `report-week6.md` mục D). 100211 khi đó còn level 8 (`report-week6.md` §5.1).
  - [x] Chụp lại KB1 sau khi cài bản mới của ba quyết định ở `report-week6.md` §5.2 (2026-11-10, ảnh `B2b_*`): 100210 (mô tả "username không tồn tại") và
    **100211 level 10** cùng nổ; `login_fail_global` 15:06:01.455 → cảnh báo 15:06:01.767 UTC.
  - [x] KB3b trung gian trên lab (2026-11-10, `TOKEN_ROTATION=on`, còn lại như Before; ảnh `B3_*`): phát lại refresh cũ
    → 401, family bị khai tử (token mới của nạn nhân cũng 401). Log `refresh_reuse` 15:15:54.391 (`src_ip`
    192.168.50.10, `user_id` 21, có `family_id`) → cảnh báo **100230 level 12** lúc 15:15:55.757 UTC (trễ 1,4 s).
  - [x] After trên lab (2026-11-10, bật hết, script kèm `--dpop`; ảnh `B4_*`):

    | Kịch bản | Kết quả tấn công | Phía phòng thủ |
    |---|---|---|
    | KB1 | **vẫn chiếm 5/500** tài khoản yếu (66 s) | chỉ phát hiện: `stuffing_suspect` + `login_fail_global` (100210, 100211) |
    | KB2 | `/api/orders/{id}`: 19 đơn lạ → 404, 1 đơn của chính `trang` → 200; `/invoice`: 20/20 → 200 (lỗ hổng cố ý) | `OBJECT_AUTHZ` chặn; `bola_suspect` (100220) |
    | KB3a | Referer chỉ còn `https://192.168.50.30/`, không có token | Nginx không còn `Referrer-Policy: unsafe-url`; app từ chối `?access_token=` |
    | KB3b | phát lại cookie không có khóa → 401 ở bước proof; nạn nhân vẫn refresh được | `DPOP` chặn; **không** có `refresh_reuse`, không có 100230 |
    | KB4 | `PATCH /api/me` kèm `role` → 422, role vẫn `customer` | `PROPERTY_AUTHZ` chặn; 0 `role_change`, không có 100261 |

    KB3b và KB4 **không** sinh cảnh báo mức cao ở After: control chặn trước khi có sự kiện để phát hiện; dấu vết chỉ
    là dòng `request` 401/422 (rule 100110, level 3). Dashboard lượt này (level ≥ 10) chỉ có
    100210, 100211, 100220 (`B4_wazuh_alert_list.png`).
- [x] B3. Chạy `backend/tests/e2e/run_e2e.py` trên lab Web Server (việc treo từ tuần 3).
  - [x] Before trên lab (2026-11-10): **69/69 PASS**, `--base https://192.168.50.30` (ảnh `reports/Tuan5/screenshots/B0_lab_e2e_before_*`).
  - [x] KB3b trung gian trên lab (2026-11-10): **73/73 PASS** (ảnh `B3_lab_e2e_rotation_*`).
  - [x] After trên lab (2026-11-10): **80/80 PASS** (ảnh `B4_lab_e2e_after_*`). Máy dev sau thay đổi ở `report-week6.md` §5.2: 80/80.

### C. After trên lab + minh chứng (điểm 7, 11, phần treo của 12)

- [x] C1. KB2 After: `/{id}` → 404, `/invoice` vẫn 200, cảnh báo 100220 (ảnh `B4_KB2_*`, `B4_wazuh_alert_list.png`).
- [x] C2. KB3b: rotation-only → `refresh_reuse` + alert 100230 (ảnh `B3_*`); rồi `DPOP=on --dpop` → 401, family
  không bị khai tử (ảnh `B4_KB3b_after_kali.png`).
- [x] C3. KB3a: collector trên Kali (HTTPS), Before lộ token qua Referer → phát lại 200 (ảnh `B1b_*`); After không
  lộ (ảnh `B4_KB3a_*`).
- [ ] C4. KB4: Before → 200 lên admin + alert **100261** (xong, ảnh `B2_wazuh_100261_*`); After → 422, không có
  100261 (xong, ảnh `B4_KB4_after_kali.png`). **Còn thiếu trong tuần này:** admin hạ role lại → **100260** (đã có
  ảnh tuần 4 `reports/Tuan4/screenshots/KB4_before_wazuh_100260_legit.png`, chưa chụp lại với bản luật hiện tại).
- [x] C5. KB1: 100210 chỉ còn tín hiệu distinct username, 100211 cho tín hiệu tổng (ảnh `B2b_*`).

**Chuyển sang `docs/report-week6.md`:** hiệu chỉnh ngưỡng (điểm 5), tự demo cách lách (điểm 6), active response
(điểm 8), số liệu định lượng (điểm 9).

**Thứ tự đã làm:** A → B1 (dev) → B2 + B3 + C trên lab.

## 3. Tiêu chí hoàn thành tuần 5

- [x] **T1.** Mỗi kịch bản KB1, KB2, KB3a, KB3b, KB4 có kết quả **trên lab** ở đủ các trạng thái của mục B, kèm
  ảnh chụp output script và cảnh báo Wazuh (rule ID, level). Đạt 2026-11-10 (ảnh `B1_*` … `B4_*`). Không chạy:
  KB3a và KB3b ở "chỉ phát hiện" (tắt rotation thì server không có gì để phát hiện, kết quả trùng Before).
- [x] **T2.** `pytest` backend sạch (291 passed sau thay đổi tuần 6); `run_e2e.py` PASS trên lab ở Before 69/69,
  KB3b trung gian 73/73, After 80/80.
- [x] **T3.** Ghi các điểm lệch đề cương đã biết (§5.2).

Không tính vào tiêu chí tuần này: hiệu chỉnh ngưỡng, lách ngưỡng, active response, đủ 10 lần lặp mỗi ô, độ trễ
p95, video demo (xem `report-week6.md`).

## 4. Kết quả đã có (máy dev, 2026-11-10)

> **Giới hạn:** tất cả số dưới đây đo trên **máy dev** (Docker Desktop, một máy, `https://localhost`, không có
> Wazuh, không có active response). Chúng xác nhận code + script chạy đúng và cho biết bậc độ lớn; **không** thay
> được số đo trên lab. Thời gian "t+…" tính từ request đầu tiên của script đến dòng log `behavior` trong `app.json`,
> chưa gồm chặng log → Wazuh (tuần 4 đo ≈ 1,5 s cho KB2).

### 4.1. Test lại toàn hệ thống

| Hạng mục | Kết quả |
|---|---|
| `pytest` backend | **287 passed** (280 cũ + 7 test mới A5); 291 sau thay đổi ở `report-week6.md` §5.2 |
| E2E qua Nginx — Before | 69/69 PASS |
| E2E qua Nginx — KB3b trung gian | 73/73 PASS |
| E2E qua Nginx — After | 80/80 PASS |
| UI Chrome (Playwright) — After | 21/21 PASS |
| Tranh chấp refresh nhiều tab — After | Web Locks bật: phiên còn; tắt (đối chứng): phiên bị khai tử |

Chưa chạy lại lần này: UI ở Before (tuần 3 đã 21/21), KB3a bằng collector + trình duyệt (E2E chỉ kiểm phía
server: `?access_token=` 200 → 401 và `Referrer-Policy`).

### 4.2. Ma trận kịch bản × trạng thái (script trong `attacks/`, seed mặc định)

| Kịch bản | Before | Chỉ phát hiện | After |
|---|---|---|---|
| **KB1** 500 combo, 1 IP | — | 5/5 tài khoản yếu bị chiếm; `stuffing_suspect` t+0,58 s; `login_fail_global` t+10,1 s | (`--dpop`) 5/5 bị chiếm; `stuffing_suspect` t+0,73 s; `login_fail_global` t+8,2 s |
| **KB1** 500 combo, 20 IP giả (XFF) | 5/5 bị chiếm, log thấy 20 `src_ip`, **không** sự kiện | 5/5 bị chiếm; `login_fail_global` t+8,3 s; `stuffing_suspect` cho **cả 20 IP** (t+13,2 → 18,9 s) | XFF bị bỏ → quy về 1 IP (như dòng trên) |
| **KB2** 20 ID + invoice | 20/20 đơn + 20/20 invoice, không sự kiện | 20/20 + 20/20; `bola_suspect` t+0,53 s | (`--dpop`) `/{id}` **0/20 (404)**, invoice 20/20 (cố ý); `bola_suspect` t+0,59 s |
| **KB3b** phát lại refresh cũ | dùng lại được (200), không sự kiện | — | rotation-only: 401, family khai tử, `refresh_reuse`. Thêm DPoP (`--dpop`): 401 ở bước proof, family **không** bị khai tử |
| **KB4** `PATCH /api/me {role}` | 200, customer → admin, đọc 5 đơn người khác; audit `role_change` route `/api/me` | — | (`--dpop`) 422, role không đổi, không có `role_change` |

Đọc bảng:

- Ở After, **KB1 vẫn chiếm được 5 tài khoản**: trên máy dev không có active response, và không control quyết định
  nào chặn được việc đăng nhập bằng mật khẩu đúng. Đây là kịch bản duy nhất mà kết quả ngăn chặn phụ thuộc hoàn
  toàn vào tầng phát hiện + phản ứng (active response, tuần 7) → cần số đo thật ở điểm 8.
- KB1 chạy ~6 req/s trên máy dev (tuần 4 trên lab: 7,9 req/s), cảnh báo đầu tiên đến trước lần chiếm đầu tiên.
- KB1 rải 20 IP vẫn bị bắt theo từng IP vì 25 tài khoản/IP > ngưỡng 5; muốn lách phải rải mỏng hơn nhiều (`report-week6.md` §4.1).

## 5. Phát hiện trong tuần / điểm cần chốt

### 5.1. Script không có `--dpop` thì "After" của KB1/KB2/KB4 là kết quả giả

Khi `DPOP=on`, `POST /auth/login` kiểm proof **trước** mật khẩu (`backend/app/auth.py`). Script KB1 cũ (không
proof) nhận 500 × 401, **0 dòng log `auth`, 0 sự kiện behavior** — trông như "After chặn hết" nhưng thật ra kịch
bản chưa hề chạy. Kẻ tấn công thật tự sinh khóa DPoP được; DPoP gắn token với khóa, không ngăn stuffing, BOLA hay
mass assignment. Vì vậy đã thêm `--dpop` (A3) và **mọi lượt After trên lab phải chạy kèm `--dpop`**. Test
`test_kb_scripts_dpop.py` ghim cả hai chiều (bật DPoP mà tắt control tương ứng thì tấn công vẫn thành công).

Hệ quả phụ cần biết: login thiếu/sai proof không sinh log `auth` và không được module hành vi đếm; chỉ thấy ở
log `request` (401). **Đã chốt 2026-11-10 (`report-week6.md` §5.2):** ghi dòng `auth` với `login_result: "invalid_dpop"`, không đếm.

### 5.2. Lệch đề cương cần nêu trong báo cáo cuối

- KB2 After: đề cương ghi endpoint chính trả **403**; hệ thống trả **404** (quyền đối tượng sai → 404,
  `docs/authz.md` §16.2).
- KB2: đề cương ghi module đếm theo **token**; hệ thống đếm theo **`user_id`** (chốt 2026-11-03).
- KB4 và 4 role là phần bổ sung sau đề cương (đã ghi ở `report-week4.md` §2.1).
- Tiêu chí "phát hiện" (cảnh báo level ≥ 10) và mức của rule 100211: `report-week6.md` §5.1.

## 6. Ghi chú máy dev (không ảnh hưởng lab)

- `.env` máy dev khi bắt đầu là bản sao nguyên `.env.example` → app từ chối khởi động (`CHANGE_ME_`). Đã sinh
  `INTERNAL_API_KEY`, `POSTGRES_PASSWORD` mới (đồng bộ mật khẩu vào volume Postgres cũ bằng `ALTER USER`), đặt
  `LOG_HOST_DIR=D:/minishop-logs` và **`PUBLIC_BASE_URL=https://localhost`** — thiếu dòng cuối thì After fail ngay
  ở login vì `htu` của proof lệch.
- Chạy kèm `deploy/compose.dev.yml` (mạng 172.31). Venv Playwright/Locust tạo tạm ngoài repo.
