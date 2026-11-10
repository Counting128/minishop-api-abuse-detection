# Báo cáo tuần 5

> **Đây là báo cáo sống của tuần 5.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Đầu tuần file này là **kế hoạch + tiêu chí**; cập nhật dần trạng thái từng mục trong tuần. Bắt đầu: **2026-11-09**.

## 1. Mục tiêu tuần

Theo đề cương (`reports/Phieu_Mau/DeCuong_DaSua.pdf`, mục 4), tuần 5–6 là **module phân tích hành vi và luật
Wazuh**. Phần cài đặt của mảng này đã xong sớm (tuần 3–4), nên tuần 5 dùng để **làm cho tầng phát hiện đứng được
trước số đo**: ngưỡng có căn cứ từ traffic hợp lệ, mọi kịch bản chạy đủ ba trạng thái trên lab có Wazuh, và tự
chỉ ra chỗ tầng này lách được. Active response (đề cương: tuần 7) bắt đầu sớm vì số liệu "thời gian phản ứng" phụ
thuộc vào nó.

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
  ~25 tài khoản/IP). Dùng luôn cho demo lách ngưỡng (D).
- [x] **A5. Test cho A3**: `backend/tests/test_kb_scripts_dpop.py` (7 test).

### B. Ba trạng thái kiểm thử (điểm 4) — Dev chạy thử, Lab chạy thật

Mỗi kịch bản chạy ở: **Before** (tắt hết, kể cả `BEHAVIOR_MODULE` và luật tùy chỉnh) / **Chỉ phát hiện**
(`BEHAVIOR_MODULE=on`, 4 control quyết định off) / **After** (bật hết). KB3b thêm trạng thái trung gian
`TOKEN_ROTATION=on, DPOP=off`.

- [x] B1. Chạy thử đủ ma trận trên máy dev (kết quả §4.2).
- [ ] B2. Chạy lại trên lab, có Wazuh: mỗi ô ghi kết quả tấn công + rule ID + level của cảnh báo.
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

    Một lượt chạy, chưa phải số liệu định lượng (mục G cần 10 lượt). 100211 vẫn ở level 8 (§5.2).
  - [ ] KB3b trung gian / After trên lab.
- [ ] B3. Chạy `backend/tests/e2e/run_e2e.py` trên lab Web Server (việc treo từ tuần 3).
  - [x] Before trên lab (2026-11-10): **69/69 PASS**, `--base https://192.168.50.30` (ảnh `reports/Tuan5/screenshots/B0_lab_e2e_before_*`).
  - [ ] KB3b trung gian và After trên lab: chạy khi lab chuyển sang các trạng thái đó (bước 3, 4).

### C. Hiệu chỉnh ngưỡng (điểm 5)

- [x] C1. (Dev, §4.4) Quét `--typo-rate` × số user, đếm báo động nhầm của `stuffing_suspect`, `login_fail_global`,
  `bola_suspect` → biết ngưỡng hiện tại chịu được tới đâu.
- [ ] C2. (Lab) Lặp lại trên Client VM với cùng tham số; số của lab mới là số đưa vào báo cáo.
- [ ] C3. **Chốt ngưỡng (Bảo + Thiện)** từ số đo, sửa `.env.example` + `docs/behavior-module.md` §2. Không đổi
  ngưỡng khi chưa có C2.
  - [x] Chốt **hướng** (2026-11-10, Bảo + Thiện): `stuffing_suspect` chỉ đếm `unknown_user` (§5.4). Đã sửa code + test.
  - [ ] Chốt **con số** (5 username / 600 s có giữ không): chờ C2.

### D. Tự demo cách lách (điểm 6)

- [x] D1. KB1 rải IP + chậm: `--xff-ips 125 --delay 1.3` ở trạng thái "chỉ phát hiện" (`TRUST_ANY_XFF=on`). Dev: §4.3; lặp lại trên lab để có cảnh báo Wazuh (hoặc sự vắng mặt của nó).
- [x] D2. KB2 dò chậm: `--delay 80 --no-invoice` (dưới 5 ID lạ / 300 s). Dev: §4.3; lặp lại trên lab.
- [ ] D3. Lặp D1 ở After (`TRUST_ANY_XFF=off`): chứng minh việc bỏ tin XFF vô hiệu hóa cách rải IP giả.
- [ ] D4. Với mỗi cách lách, ghi **control quyết định nào vẫn chặn** (hoặc nói thẳng là không control nào chặn).

### E. After trên lab + minh chứng (điểm 7, 11, phần treo của 12)

- [ ] E1. KB2 After: `/{id}` → 404, `/invoice` vẫn 200, cảnh báo 100220. Chụp output + dòng `bola_suspect` + alert.
- [ ] E2. KB3b: rotation-only → `refresh_reuse` + alert 100230; rồi `DPOP=on --dpop` → 401, family không bị khai tử.
- [ ] E3. KB3a: collector trên Kali (HTTPS), Before lộ token qua Referer → phát lại 200; After không lộ + 401.
- [ ] E4. KB4: Before → 200 lên admin + alert **100261**; admin hạ role lại → **100260**; After → 422, không có 100261.
- [ ] E5. KB1: kiểm 100210 chỉ còn tín hiệu distinct username, 100211 cho tín hiệu tổng.

### F. Active response (điểm 8, Thiện) — bắt đầu trong tuần, hạn theo đề cương là tuần 7

- [ ] F1. `stuffing_suspect` (100210) / hammering (100241) → ghi IP vào `blocklist.map` tại chỗ + `nginx -s reload`,
  tự gỡ sau 15 phút (`docs/wazuh-response.md`).
- [ ] F2. `bola_suspect` (100220), `refresh_reuse` (100230), leo quyền (100261) → `/internal/revoke` (và
  `/internal/lock` nếu chốt).
- [ ] F3. Đưa script + cấu hình `ossec.conf` liên quan vào `deploy/wazuh/`.

### G. Số liệu định lượng (điểm 9) — chỉ bắt đầu khi B2 + C3 xong; kéo sang tuần 8–9 là đúng lịch đề cương

- [ ] G1. Chốt quy trình đo theo đề cương mục 7: **10 lần mỗi kịch bản × trạng thái**, báo trung vị kèm min/max.
- [ ] G2. Chạy thử 1 vòng đầy đủ cho KB2 (kịch bản ngắn nhất) để kiểm quy trình.

**Thứ tự:** A → B1 → C1 + D (dev) → đem lên lab: B2 + E → C2 → C3 → F song song → G.

## 3. Tiêu chí hoàn thành tuần 5

Tuần 5 coi là xong khi:

- [ ] **T1.** Mỗi kịch bản KB1, KB2, KB3a, KB3b, KB4 có kết quả **trên lab** ở đủ các trạng thái của mục B, kèm
  ảnh chụp output script và cảnh báo Wazuh (rule ID, level).
- [ ] **T2.** Có bảng báo động nhầm từ Locust trên lab cho ít nhất 3 mức `--typo-rate` × 2 mức số user, và ngưỡng
  trong `.env.example` được **chốt lại dựa trên bảng đó** (giữ nguyên cũng được, miễn có số đo đi kèm).
- [ ] **T3.** Có ít nhất một lượt lách thành công cho KB1 và một cho KB2 (module không phát sự kiện), mỗi lượt ghi
  rõ thiệt hại còn lại và control nào chặn.
- [ ] **T4.** Active response chạy đầu-cuối cho **ít nhất một** kịch bản trên lab (tấn công → cảnh báo → phản
  ứng), có timeline 3 mốc thời gian.
- [ ] **T5.** `pytest` backend sạch; `run_e2e.py` PASS ở Before / KB3b trung gian / After (dev: đã đạt, §4.1; lab: B3).
- [ ] **T6.** Chốt hai điểm lệch đề cương ở §5.2 và §5.3 (ghi quyết định vào đây).

Không tính vào tiêu chí tuần này: đủ 10 lần lặp mỗi ô (G), độ trễ p95 khi bật/tắt module, video demo.

## 4. Kết quả đã có (máy dev, 2026-11-10)

> **Giới hạn:** tất cả số dưới đây đo trên **máy dev** (Docker Desktop, một máy, `https://localhost`, không có
> Wazuh, không có active response). Chúng xác nhận code + script chạy đúng và cho biết bậc độ lớn; **không** thay
> được số đo trên lab. Thời gian "t+…" tính từ request đầu tiên của script đến dòng log `behavior` trong `app.json`,
> chưa gồm chặng log → Wazuh (tuần 4 đo ≈ 1,5 s cho KB2).

### 4.1. Test lại toàn hệ thống

| Hạng mục | Kết quả |
|---|---|
| `pytest` backend | **287 passed** (280 cũ + 7 test mới A5) |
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
  toàn vào tầng phát hiện + phản ứng (F1) → cần số đo thật ở điểm 8.
- KB1 chạy ~6 req/s trên máy dev (tuần 4 trên lab: 7,9 req/s), cảnh báo đầu tiên đến trước lần chiếm đầu tiên.
- KB1 rải 20 IP vẫn bị bắt theo từng IP vì 25 tài khoản/IP > ngưỡng 5; muốn lách phải rải mỏng hơn nhiều (D1).

### 4.3. Lách ngưỡng (D1, D2) — trạng thái "chỉ phát hiện"

| Lượt | Lệnh | Sự kiện behavior | Thiệt hại | Control quyết định nào chặn |
|---|---|---|---|---|
| KB1 rải IP + chậm | `kb1_stuffing.py --xff-ips 125 --delay 1.3` (500 combo, 696 s, 0,7 req/s, 4 tài khoản/IP) | **0** (không `stuffing_suspect`, không `login_fail_global`) | 5/5 tài khoản yếu bị chiếm | Với **IP giả qua XFF**: `TRUST_ANY_XFF=off` quy mọi request về 1 IP → bị bắt lại (cần chạy D3 để có số). Với **IP thật** (botnet/proxy): **không control nào chặn** — mật khẩu yếu đúng thì đăng nhập được |
| KB2 dò chậm | `kb2_bola.py --range 1-8 --delay 80 --no-invoice` (641 s, 1 ID / 80 s) | **0** (không `bola_suspect`) | Before: 8/8 đơn người khác đọc được | `OBJECT_AUTHZ=on` → 404 mọi ID, thiệt hại = 0 dù không phát hiện (trừ `/invoice` cố ý mở) |

Ghi chú:

- KB1 lách được nhưng phải trả giá bằng tốc độ: 0,7 req/s so với ~6 req/s, tức 500 combo mất gần 12 phút thay vì
  ~80 giây. Ngưỡng tổng `50/60 s` là thứ ép tốc độ này; rải IP đơn thuần (20 IP, tốc độ cũ) vẫn bị bắt (§4.2).
- Lượt KB2 đầu tiên hỏng vì access token hết hạn sau 300 s (ID thứ 5 trở đi toàn 401) → `kb2_bola.py` giờ tự
  đăng nhập lại khi gặp 401. Đăng nhập lại **không** reset bộ đếm (khóa theo `user_id`), nhưng dò chậm hơn cửa sổ
  thì bộ đếm tự trôi.

### 4.4. Báo động nhầm với traffic hợp lệ (C1)

Locust trên máy dev, mọi user ảo chung 1 IP, 20 tài khoản trong `users.csv`, `--relogin-weight 1`, ngưỡng mặc định
(`5 username/600 s` mỗi IP; `50 login sai/60 s` toàn hệ thống; `5 đơn lạ/300 s`). Cột "t+" là giây từ đầu lượt chạy
đến sự kiện.

| Trạng thái | User | `--typo-rate` | Phút | Login OK | Gõ sai | Username gõ sai khác nhau | `stuffing_suspect` | `login_fail_global` | `bola_suspect` | Lỗi Locust |
|---|---|---|---|---|---|---|---|---|---|---|
| Chỉ phát hiện | 20 | 0 | 3 | 106 | 0 | 0 | 0 | 0 | 0 | 0/1292 |
| Chỉ phát hiện | 20 | 0,05 | 3 | 105 | 9 | 8 | **1** (t+93) | 0 | 0 | 0/1313 |
| Chỉ phát hiện | 20 | 0,1 | 3 | 117 | 14 | 12 | **1** (t+73) | 0 | 0 | 0/1331 |
| Chỉ phát hiện | 20 | 0,2 | 3 | 104 | 22 | 13 | **1** (t+1) | 0 | 0 | 0/1332 |
| Chỉ phát hiện | 50 | 0,05 | 3 | 250 | 12 | 10 | **1** (t+9) | 0 | 0 | 0/3200 |
| Chỉ phát hiện | 50 | 0,1 | 3 | 262 | 32 | 16 | **1** (t+11) | 0 | 0 | 0/3233 |
| Chỉ phát hiện | 50 | 0,2 | 3 | 260 | 52 | 20 | **1** (t+4) | 0 | 0 | 0/3322 |
| After (DPoP) | 20 | 0 | 2 | 73 | 0 | 0 | 0 | 0 | 0 | 0/887 |
| After (DPoP) | 50 | 0,1 | 2 | 171 | 16 | 11 | **1** (t+26) | 0 | 0 | 0/1913 |

Đọc bảng:

- **Traffic sạch: 0 báo động nhầm** ở cả hai trạng thái; `bola_suspect` và `login_fail_global` không báo nhầm lần nào.
- **`stuffing_suspect` báo nhầm ở mọi lượt có gõ sai.** Nguyên nhân là cấu trúc chứ không phải tham số: ngưỡng đếm
  *username khác nhau gõ sai từ một IP*, nên chỉ cần **5 người khác nhau sau cùng một NAT gõ nhầm mật khẩu trong
  10 phút** là nổ. Mỗi lượt chỉ có 1 sự kiện vì module phát tối đa 1 lần/cửa sổ/khóa. Nếu active response F1 chặn
  IP theo luật 100210 thì **cả NAT bị chặn 15 phút** → đây là đầu vào chính cho C3.
- Locust ký DPoP chạy được ở After (0 lỗi) → đo baseline After trên lab được rồi.
- **Đừng dùng số tuyệt đối ở đây làm kết luận:** `--relogin-weight 1` làm mỗi user đăng nhập lại khoảng 5 lần
  trong 3 phút (dày hơn người thật nhiều), và chỉ có 20 tài khoản. `--typo-rate` là đầu vào thí nghiệm. Việc cần
  làm ở C2 là chọn tham số có lý do (ví dụ 1 lần đăng nhập/phiên) rồi đo lại trên lab.
- Độ trễ p95 không ghi vào bảng: trên máy dev Locust, API và việc ký ES256 tranh cùng CPU nên không so được
  Before/After. Đo ở lab (điểm 9).

**Đo lại sau khi chốt hướng (b) (2026-11-10, máy dev, cùng cách đo, 2 phút mỗi lượt):**

| Trạng thái | User | `--typo-rate` | Login OK | Gõ sai | Username gõ sai khác nhau | `stuffing_suspect` | `login_fail_global` | `bola_suspect` | Lỗi Locust |
|---|---|---|---|---|---|---|---|---|---|
| Chỉ phát hiện | 20 | 0,1 | 79 | 10 | 9 | **0** | 0 | 0 | 0/898 |
| Chỉ phát hiện | 50 | 0,2 | 180 | 34 | 18 | **0** | 0 | 0 | 0/2153 |

KB1 (500 combo, 1 IP, `--delay 0`) trên cùng stack vẫn bị bắt: `stuffing_suspect` ở username không tồn tại thứ 5,
`login_fail_global` sau đó khoảng 3 s; 5/5 tài khoản yếu vẫn bị chiếm (tầng này chỉ phát hiện). Locust chỉ mô phỏng
gõ sai **mật khẩu**; người thật gõ sai cả username thì vẫn được đếm, nên con số ngưỡng vẫn phải chờ C2 trên lab.

Các hướng đã bàn ở C3 (đã chọn (b), xem §5.4): (a) nâng ngưỡng distinct username; (b) chỉ tính
`unknown_user` hoặc cho nó trọng số cao hơn `wrong_password` — KB1 có 480/495 lần sai là `unknown_user`, người
thật gõ nhầm gần như luôn là `wrong_password`; (c) giữ ngưỡng nhưng đổi phản ứng của 100210 từ chặn IP sang chỉ
cảnh báo khi tỉ lệ `unknown_user` thấp. Mỗi hướng đều phải đo lại cả KB1 (còn bắt được không) lẫn bảng trên.

## 5. Phát hiện trong tuần / điểm cần chốt

### 5.1. Script không có `--dpop` thì "After" của KB1/KB2/KB4 là kết quả giả

Khi `DPOP=on`, `POST /auth/login` kiểm proof **trước** mật khẩu (`backend/app/auth.py`). Script KB1 cũ (không
proof) nhận 500 × 401, **0 dòng log `auth`, 0 sự kiện behavior** — trông như "After chặn hết" nhưng thật ra kịch
bản chưa hề chạy. Kẻ tấn công thật tự sinh khóa DPoP được; DPoP gắn token với khóa, không ngăn stuffing, BOLA hay
mass assignment. Vì vậy đã thêm `--dpop` (A3) và **mọi lượt After trên lab phải chạy kèm `--dpop`**. Test
`test_kb_scripts_dpop.py` ghim cả hai chiều (bật DPoP mà tắt control tương ứng thì tấn công vẫn thành công).

Hệ quả phụ cần biết: login thiếu/sai proof không sinh log `auth` và không được module hành vi đếm; chỉ thấy ở
log `request` (401). **Đã chốt 2026-11-10 (§5.4):** ghi dòng `auth` với `login_result: "invalid_dpop"`, không đếm.

### 5.2. Tiêu chí "phát hiện" của đề cương: cảnh báo Wazuh mức ≥ 10 trong 5 phút

Mức luật hiện tại: 100210 = 10, 100220 = 10, 100230 = 12, 100261 = 12 → đạt. **100211 (`login_fail_global`) = 8**
→ một lượt KB1 rải IP mà chỉ nổ 100211 sẽ **không** được tính là "phát hiện" theo định nghĩa đề cương. Chọn một:
(a) giữ mức 8 và báo cáo trung thực là "có cảnh báo mức thấp, không tính phát hiện"; (b) nâng 100211 lên 10 sau
khi C2 cho thấy nó không báo nhầm. **Đã chốt 2026-11-10: (b)**, kèm điều kiện ở §5.4.

### 5.3. Lệch đề cương cần nêu trong báo cáo cuối

- KB2 After: đề cương ghi endpoint chính trả **403**; hệ thống trả **404** (quyền đối tượng sai → 404,
  `docs/authz.md` §16.2).
- KB2: đề cương ghi module đếm theo **token**; hệ thống đếm theo **`user_id`** (chốt 2026-11-03).
- KB4 và 4 role là phần bổ sung sau đề cương (đã ghi ở `report-week4.md` §2.1).

### 5.4. Ba quyết định chốt 2026-11-10 (Bảo + Thiện)

| # | Quyết định | Đã sửa trong repo | Còn phải làm trên lab |
|---|---|---|---|
| 1 | `stuffing_suspect` chỉ đếm username **không tồn tại** (`unknown_user`); `wrong_password` chỉ còn vào `login_fail_global` | `backend/app/behavior.py`, `auth.py`, `test_behavior.py`, `docs/behavior-module.md` §2–§3, `docs/log-format.md`, `docs/scenarios.md` | `git pull` + `up -d --build`; đo lại C2 rồi mới chốt con số ngưỡng |
| 2 | Rule 100211 (`login_fail_global`) từ level 8 lên **10** | `deploy/wazuh/minishop_rules.xml`, `test_wazuh_rules.py` | Thiện xác nhận active response gắn theo `<rules_id>` chứ không theo `<level>`; baseline C2 không nổ nhầm 100211; rồi mới cài luật lên Wazuh Server (`docs/lab-setup.md` §9) |
| 3 | Login thiếu/sai DPoP proof ghi dòng `auth` với `login_result: "invalid_dpop"`, **không** vào bộ đếm hành vi | `auth.py`, `logging_json.py`, `test_dpop_server.py`, luật mới 100204 (level 5), `docs/log-format.md` | Cài luật cùng lượt với (2) |

Giới hạn mới phải nêu trong báo cáo (hệ quả của quyết định 1): danh sách toàn username có thật (password spraying)
không sinh `unknown_user` nên không nổ `stuffing_suspect`; chỉ còn `login_fail_global` và luật brute force 100202.

Các ảnh `B2_*` (chỉ phát hiện, 2026-11-10) chụp **trước** ba thay đổi này: 100211 trong ảnh còn level 8, và
`stuffing_suspect` khi đó đếm cả `wrong_password`. Lượt KB1 đó có 5 username đầu đều là `unknown_user` nên kết quả
không đổi, nhưng sau khi cài bản mới nên chụp lại ảnh 100211.

## 6. Ghi chú máy dev (không ảnh hưởng lab)

- `.env` máy dev khi bắt đầu là bản sao nguyên `.env.example` → app từ chối khởi động (`CHANGE_ME_`). Đã sinh
  `INTERNAL_API_KEY`, `POSTGRES_PASSWORD` mới (đồng bộ mật khẩu vào volume Postgres cũ bằng `ALTER USER`), đặt
  `LOG_HOST_DIR=D:/minishop-logs` và **`PUBLIC_BASE_URL=https://localhost`** — thiếu dòng cuối thì After fail ngay
  ở login vì `htu` của proof lệch.
- Chạy kèm `deploy/compose.dev.yml` (mạng 172.31). Venv Playwright/Locust tạo tạm ngoài repo.
