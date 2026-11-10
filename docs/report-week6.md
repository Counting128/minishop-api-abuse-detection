# Báo cáo tuần 6

> **Đây là báo cáo sống của tuần 6.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Tuần 6 theo lịch bắt đầu **2026-11-16**. File tách ra từ `report-week5.md` ngày 2026-11-10 (chia đôi việc của
> tuần 5–6). **Một phần đã làm sớm ngày 2026-11-10**; mục nào làm sớm đều ghi đúng ngày thực tế.

## 1. Mục tiêu tuần

Nửa sau của mảng "module phân tích hành vi và luật Wazuh" (đề cương tuần 5–6): **hiệu chỉnh và giới hạn**. Tuần 5
(`report-week5.md`) đã cho thấy mọi kịch bản chạy đúng ở đủ các trạng thái trên lab; tuần 6 trả lời ba câu còn lại:

1. Ngưỡng có **báo nhầm** với traffic hợp lệ không, và con số ngưỡng dựa trên số đo nào?
2. Tầng phát hiện **lách được tới đâu**, và control quyết định nào vẫn chặn khi nó bị lách?
3. Tiêu chí "phát hiện" của đề cương (cảnh báo level ≥ 10) áp vào luật hiện tại ra sao?

Ngoài ra: chuẩn bị công cụ cho đo định lượng tuần 8–9, và theo dõi active response (tuần 7, Thiện).

## 2. Kế hoạch cụ thể

Số trong ngoặc là điểm tương ứng ở `report-week4.md` §2. "Dev" = máy dev (không có Wazuh); "Lab" = 4 VM.

### A. Hiệu chỉnh ngưỡng (điểm 5)

- [x] A1. (Dev, §4.2, 2026-11-10) Quét `--typo-rate` × số user, đếm báo động nhầm của `stuffing_suspect`,
  `login_fail_global`, `bola_suspect` → biết ngưỡng hiện tại chịu được tới đâu.
- [x] A2. Chốt **hướng** (2026-11-10, Bảo + Thiện): `stuffing_suspect` chỉ đếm `unknown_user` (§5.2). Đã sửa
  code + test, đo lại trên máy dev (§4.2), cài lên lab.
- [x] A3. (Lab, 2026-11-11, kết quả §4.3) Baseline Locust trên Client VM: 3 lượt × 5 phút (sạch 20 user; 50 user gõ sai 10 %; 50 user gõ sai
  20 %), đếm sự kiện `behavior`, cảnh báo Wazuh level ≥ 8 và status Nginx. Số của lab mới là số đưa vào báo cáo.
- [x] A4. (Lab, 2026-11-11, §4.4) Lặp A3 ở After (`DPOP=on`): 2 lượt, 0 báo động nhầm, 0 lỗi.
- [ ] A6. (Lab) Đo trường hợp A3/A4 chưa phủ: người thật gõ sai **username** (thứ `stuffing_suspect` đang đếm).
  Công cụ xong 2026-11-11: `locust/locustfile.py --username-typo-rate`, `locust/analyze_login_fp.py` (tính số
  username không tồn tại khác nhau nhiều nhất trong một cửa sổ 600 s → một lượt chạy trả lời cho mọi ngưỡng),
  `backend/tests/test_analyze_login_fp.py`. Chạy thử máy dev (50 user, `--relogin-weight 1`, 5 % gõ sai username,
  147 s): 15 username lạ khác nhau từ một IP → ngưỡng 5 **báo nhầm**. Số báo nhầm gần như chỉ phụ thuộc
  λ = (số lần đăng nhập từ IP đó trong 10 phút) × (tỉ lệ gõ sai username); lượt thử này tương đương khoảng
  930 lần đăng nhập / 10 phút, dày hơn nhiều so với một NAT thật. Cần 3 lượt × 11 phút trên lab với tải có lý do.
- [ ] A5. **Chốt con số ngưỡng (Bảo + Thiện)** từ A3: `5 username / 600 s` có giữ không; sửa `.env.example` +
  `docs/behavior-module.md` §2 (giữ nguyên cũng được, miễn có số đo đi kèm).

### B. Tự demo cách lách (điểm 6)

- [x] B1. KB1 rải IP + chậm: `--xff-ips 125 --delay 1.3` ở "chỉ phát hiện" (`TRUST_ANY_XFF=on`). Dev §4.1; lab
  2026-11-10 (bảng dưới).
- [x] B2. KB2 dò chậm: `--delay 80 --no-invoice` (dưới 5 ID lạ / 300 s). Dev §4.1; lab 2026-11-10.
- [x] B3. Password spraying trên username có thật (giới hạn mới của §5.2). Lab 2026-11-10.
- [x] B4. (Lab, 2026-11-11, §4.4) Lặp B1 ở After (`TRUST_ANY_XFF=off`, kèm `--dpop`): cách rải IP giả bị vô hiệu,
  lượt chạy bị phát hiện (100210) sau 5 username đầu.
- [x] B5. (2026-11-11, §4.5) Bảng tổng hợp: mỗi cách lách, tầng phát hiện có thấy không, control quyết định nào
  vẫn chặn, thiệt hại còn lại.

**Trên lab (2026-11-10, chỉ phát hiện, bản code sau §5.2; ảnh `reports/Tuan6/screenshots/B5_*`):**

| Lượt | Lệnh | Kết quả tấn công | Sự kiện `behavior` | Cảnh báo Wazuh |
|---|---|---|---|---|
| KB1 rải IP + chậm | `kb1_stuffing.py --xff-ips 125 --delay 1.3` | 5/500 tài khoản bị chiếm, 694 s, log thấy 126 `src_ip` | **0** | **0** (lọc level ≥ 8) |
| KB2 dò chậm | `kb2_bola.py --range 1-8 --delay 80 --no-invoice` | 8/8 đơn của người khác, 640 s (đăng nhập lại 1 lần khi token hết hạn) | **0** | **0** |
| Password spraying (giới hạn mới của §5.2) | 20 username có thật × 1 mật khẩu sai, 1 IP, 2,6 s | 0 tài khoản (mật khẩu thử không đúng) | **0** (toàn `wrong_password`, 20 < 50) | chỉ 100202 brute force, **level 8** → chưa tính "phát hiện" theo đề cương |

Hai lượt đầu chạy song song. Kết luận giữ nguyên như máy dev: tầng ngưỡng lách được bằng pacing + rải IP; thứ
chặn được KB2 là `OBJECT_AUTHZ`, còn KB1 không có control quyết định nào chặn.

### C. Tiêu chí phát hiện và điểm còn mở

- [x] C1. Rule 100211 lên level 10; log `invalid_dpop` + rule 100204 (§5.1, §5.2). Cài lên lab 2026-11-10.
- [ ] C2. Chốt (Bảo + Thiện): có thêm luật cảnh báo cho **lần thử bị chặn ở After** không — KB4 (`PATCH /api/me`
  trả 422) và KB3b (refresh thiếu proof trả 401) hiện chỉ để lại dòng `request` level 3 (§5.3).
- [ ] C3. Chốt (Bảo + Thiện): password spraying chỉ nổ 100202 level 8 — nâng mức, thêm tín hiệu, hay chỉ nêu
  giới hạn trong báo cáo (§5.3).

- [ ] C4. Chốt (Bảo + Thiện): luật **100202** báo nhầm với traffic hợp lệ sau NAT (§4.3) — nâng ngưỡng, chỉ đếm
  `unknown_user`, hay bỏ luật vì đã có `stuffing_suspect` + `login_fail_global`. Liên quan C3 (spraying chỉ nổ
  đúng luật này).

### D. Chuẩn bị đo định lượng (điểm 9) — số liệu chính thức là việc của tuần 8–9

- [ ] D1. Chốt quy trình đo theo đề cương mục 7: **10 lần mỗi kịch bản × trạng thái**, báo trung vị kèm min/max.
- [ ] D2. Script tự chạy một kịch bản N lần và tự thu mốc thời gian (request đầu → dòng log → cảnh báo Wazuh),
  thay cho chạy tay + chụp ảnh từng lượt.
- [ ] D3. Chạy thử 1 vòng đầy đủ cho KB2 (kịch bản ngắn nhất) để kiểm quy trình.

### E. Active response (điểm 8, Thiện) — bắt đầu trong tuần, hạn theo đề cương là tuần 7

- [ ] E1. `stuffing_suspect` (100210) / hammering (100241) → ghi IP vào `blocklist.map` tại chỗ + `nginx -s reload`,
  tự gỡ sau 15 phút (`docs/wazuh-response.md`).
- [ ] E2. `bola_suspect` (100220), `refresh_reuse` (100230), leo quyền (100261) → `/internal/revoke` (và
  `/internal/lock` nếu chốt).
- [ ] E3. Đưa script + cấu hình `ossec.conf` liên quan vào `deploy/wazuh/`.
- Ràng buộc từ §5.2: khối `<active-response>` phải gắn theo `<rules_id>`, không theo `<level>` (100211 level 10
  không mang IP của kẻ tấn công).

**Thứ tự:** A3 → A5; B4 làm cùng lượt After với A4; C2, C3 chốt trong buổi họp nhóm; D2 làm trên máy dev trước;
E song song.

## 3. Tiêu chí hoàn thành tuần 6

- [ ] **T1.** Có bảng báo động nhầm từ Locust **trên lab** (A3: xong 2026-11-11, §4.3), và ngưỡng trong `.env.example` được chốt lại dựa
  trên bảng đó.
- [x] **T2.** Có ít nhất một lượt lách thành công cho KB1 và một cho KB2 trên lab (module không phát sự kiện), mỗi
  lượt ghi rõ thiệt hại còn lại. Đạt 2026-11-10 (mục B). Bảng "control nào chặn" hoàn chỉnh: B5.
- [x] **T3.** B4 có kết quả trên lab. Đạt 2026-11-11 (§4.4).
- [x] **T4.** Chốt mức của rule 100211 và cách ghi log login sai proof (§5.1, §5.2). Đạt 2026-11-10.
- [ ] **T5.** C2, C3 và C4 có quyết định ghi vào §5.3.
- [ ] **T6.** Script D2 chạy được trên máy dev cho ít nhất KB2.

Không tính vào tiêu chí tuần này: active response chạy đầu-cuối (tuần 7), đủ 10 lần lặp mỗi ô trên lab và độ trễ
p95 (tuần 8–9), video demo.

## 4. Kết quả đã có

> **Giới hạn:** số ở §4.1–§4.2 đo trên **máy dev** (Docker Desktop, một máy, `https://localhost`, không có Wazuh)
> trừ khi ghi rõ "lab". Chúng cho biết bậc độ lớn, **không** thay được số đo trên lab.

### 4.1. Lách ngưỡng — máy dev, trạng thái "chỉ phát hiện" (2026-11-10)

| Lượt | Lệnh | Sự kiện behavior | Thiệt hại | Control quyết định nào chặn |
|---|---|---|---|---|
| KB1 rải IP + chậm | `kb1_stuffing.py --xff-ips 125 --delay 1.3` (500 combo, 696 s, 0,7 req/s, 4 tài khoản/IP) | **0** (không `stuffing_suspect`, không `login_fail_global`) | 5/5 tài khoản yếu bị chiếm | Với **IP giả qua XFF**: `TRUST_ANY_XFF=off` quy mọi request về 1 IP → bị bắt lại (cần chạy B4 để có số). Với **IP thật** (botnet/proxy): **không control nào chặn** — mật khẩu yếu đúng thì đăng nhập được |
| KB2 dò chậm | `kb2_bola.py --range 1-8 --delay 80 --no-invoice` (641 s, 1 ID / 80 s) | **0** (không `bola_suspect`) | Before: 8/8 đơn người khác đọc được | `OBJECT_AUTHZ=on` → 404 mọi ID, thiệt hại = 0 dù không phát hiện (trừ `/invoice` cố ý mở) |

Ghi chú:

- KB1 lách được nhưng phải trả giá bằng tốc độ: 0,7 req/s so với ~6 req/s, tức 500 combo mất gần 12 phút thay vì
  ~80 giây. Ngưỡng tổng `50/60 s` là thứ ép tốc độ này; rải IP đơn thuần (20 IP, tốc độ cũ) vẫn bị bắt (`report-week5.md` §4.2).
- Lượt KB2 đầu tiên hỏng vì access token hết hạn sau 300 s (ID thứ 5 trở đi toàn 401) → `kb2_bola.py` giờ tự
  đăng nhập lại khi gặp 401. Đăng nhập lại **không** reset bộ đếm (khóa theo `user_id`), nhưng dò chậm hơn cửa sổ
  thì bộ đếm tự trôi.

Kết quả cùng hai lượt này **trên lab**: bảng ở mục B (§2).

### 4.2. Báo động nhầm với traffic hợp lệ — máy dev (2026-11-10)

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
  10 phút** là nổ. Mỗi lượt chỉ có 1 sự kiện vì module phát tối đa 1 lần/cửa sổ/khóa. Nếu active response E1 chặn
  IP theo luật 100210 thì **cả NAT bị chặn 15 phút** → đây là đầu vào chính cho quyết định ở §5.2.
- Locust ký DPoP chạy được ở After (0 lỗi) → đo baseline After trên lab được rồi.
- **Đừng dùng số tuyệt đối ở đây làm kết luận:** `--relogin-weight 1` làm mỗi user đăng nhập lại khoảng 5 lần
  trong 3 phút (dày hơn người thật nhiều), và chỉ có 20 tài khoản. `--typo-rate` là đầu vào thí nghiệm. Việc cần
  làm ở A3 là chọn tham số có lý do (ví dụ 1 lần đăng nhập/phiên) rồi đo lại trên lab.
- Độ trễ p95 không ghi vào bảng: trên máy dev Locust, API và việc ký ES256 tranh cùng CPU nên không so được
  Before/After. Đo ở lab (điểm 9).

**Đo lại sau khi chốt hướng (b) (2026-11-10, máy dev, cùng cách đo, 2 phút mỗi lượt):**

| Trạng thái | User | `--typo-rate` | Login OK | Gõ sai | Username gõ sai khác nhau | `stuffing_suspect` | `login_fail_global` | `bola_suspect` | Lỗi Locust |
|---|---|---|---|---|---|---|---|---|---|
| Chỉ phát hiện | 20 | 0,1 | 79 | 10 | 9 | **0** | 0 | 0 | 0/898 |
| Chỉ phát hiện | 50 | 0,2 | 180 | 34 | 18 | **0** | 0 | 0 | 0/2153 |

KB1 (500 combo, 1 IP, `--delay 0`) trên cùng stack vẫn bị bắt: `stuffing_suspect` ở username không tồn tại thứ 5,
`login_fail_global` sau đó khoảng 3 s; 5/5 tài khoản yếu vẫn bị chiếm (tầng này chỉ phát hiện). Locust chỉ mô phỏng
gõ sai **mật khẩu**; người thật gõ sai cả username thì vẫn được đếm, nên con số ngưỡng vẫn phải chờ A3 trên lab.

Các hướng đã bàn (đã chọn (b), xem §5.2): (a) nâng ngưỡng distinct username; (b) chỉ tính
`unknown_user` hoặc cho nó trọng số cao hơn `wrong_password` — KB1 có 480/495 lần sai là `unknown_user`, người
thật gõ nhầm gần như luôn là `wrong_password`; (c) giữ ngưỡng nhưng đổi phản ứng của 100210 từ chặn IP sang chỉ
cảnh báo khi tỉ lệ `unknown_user` thấp. Mỗi hướng đều phải đo lại cả KB1 (còn bắt được không) lẫn bảng trên.

### 4.3. Báo động nhầm với traffic hợp lệ — LAB (2026-11-11, A3)

Locust trên Client VM (`192.168.50.20`, mọi user ảo chung IP này), trạng thái "chỉ phát hiện", bản code sau §5.2,
ngưỡng mặc định, 5 phút mỗi lượt, 20 tài khoản trong `users.csv`. Ảnh `reports/Tuan6/screenshots/B6_*`.

| Lượt | User | `--typo-rate` | `--relogin-weight` | Request (lỗi Locust) | req/s | Login OK | `wrong_password` | Sự kiện `behavior` | Status Nginx | Wazuh level ≥ 8 |
|---|---|---|---|---|---|---|---|---|---|---|
| A | 20 | 0 | 0 | 1914 (0) | 6,4 | 20 | 0 | **0** | 200, 204 | 0 |
| B | 50 | 0,1 | 1 | 4486 (0) | 15,0 | 304 | 31 | **0** | 200, 204, 401 (31) | 3 × **100202** (level 8) |
| B lần 2 | 50 | 0,1 | 1 | 5427 (0) | 18,1 | 398 | 35 | **0** | 200, 204, 401 (35) | chưa xem |
| C | 50 | 0,2 | 1 | 5504 (0) | 18,3 | 403 | 74 | **0** | 200, 204, 401 (74) | 7 × **100202** (level 8) |

Đọc bảng:

- **Module hành vi: 0 báo động nhầm ở cả ba lượt**, kể cả lượt C có 74 lần gõ sai. Không có `unknown_user` nào
  (Locust chỉ gõ sai mật khẩu), `login_fail_global` cũng không nổ (74 lần sai / 300 s ≈ 15 lần/phút, ngưỡng 50).
  Không có 429 hay 5xx. → căn cứ để giữ `5 username không tồn tại / 600 s` (việc A5 chờ Bảo + Thiện xác nhận).
- **Luật Wazuh 100202 báo nhầm 10 lần** (3 ở lượt B, 7 ở lượt C): "10+ login thất bại trong 2 phút từ một IP" do
  Wazuh tự đếm, gộp mọi username. 50 người sau một NAT gõ sai là đủ. Đây đúng là kiểu báo nhầm vừa gỡ khỏi
  `stuffing_suspect`, nhưng còn nguyên ở luật này. Level 8 nên không tính "phát hiện" theo đề cương và chưa gắn
  active response, nhưng phải xử lý trước khi ai đó gắn phản ứng vào nó. Việc C4.
- **Giới hạn của phép đo:** biến mốc `M`, `N` trên Web Server không đặt lại giữa lượt A, B, C, nên số server của
  lượt B và C là số **cộng dồn** (B = A+B, C = A+B+C); các số trong bảng đã trừ ra và khớp với số Locust in. Kết
  luận "0 sự kiện" không bị ảnh hưởng (cộng dồn vẫn 0). Lượt B lần 2 là số riêng của lượt. `--relogin-weight 1`
  làm mỗi user đăng nhập lại 6–8 lần trong 5 phút, dày hơn người thật.
- **Độ trễ bất thường ở lượt B lần 1 không lặp lại.** Lần 1 (00:07–00:12): `/auth/login` trung vị 89 ms nhưng
  p90 = 30 s, max 56 s, các GET có đuôi tới 13 s, chỉ đạt 15,0 req/s. Chạy lại cùng tham số (lần 2, 00:41–00:46):
  login p95 = 490 ms, max 642 ms, 18,1 req/s, ngang lượt C. Không lượt nào có lỗi. Kết luận: hiện tượng nhất
  thời ở lần 1 (chưa xác định nguyên nhân; lab chạy trên máy chủ dùng chung), không phải đặc tính của hệ thống.
  Số độ trễ dùng về sau lấy từ lần 2.
- **Ảnh:** lần 1 là `B6_locust_B_client_*` và `B6_locust_B_server_cumulative_A_B.png` (chụp lại từ lịch sử
  terminal ngày 2026-11-11); lần 2 là `B6_locust_B2_rerun_*`.

### 4.4. Lượt After trên lab (2026-11-11, A4 + B4)

Bật hết (`TRUST_ANY_XFF=off`, `DPOP=on`). Ảnh `reports/Tuan6/screenshots/B7_*`.

**B4. KB1 giả 125 IP ở After** — đúng lệnh lách của mục B, thêm `--dpop`:

| | Chỉ phát hiện (`TRUST_ANY_XFF=on`, mục B) | After (`TRUST_ANY_XFF=off`) |
|---|---|---|
| Lệnh | `--xff-ips 125 --delay 1.3` | `--xff-ips 125 --delay 1.3 --dpop` |
| Kết quả tấn công | 5/500 tài khoản, 694 s | 5/500 tài khoản, 697 s |
| IP server nhìn thấy ở `/auth/login` | 126 | **2**: `192.168.50.10` (Kali, 500 request) và `192.168.50.20` (Locust lượt D, 20 request) |
| Sự kiện `stuffing_suspect` | 0 | 2, `src_ip` = `192.168.50.10`: 18:18:45.656Z (`count` = 5) và 18:28:45.769Z (`count` = 413) |
| Cảnh báo Wazuh level ≥ 8 | 0 | 51 trong 01:18–01:35: 100210 (level 10, `firedtimes` = 2) + nhiều 100202 (level 8) |

- Header `X-Forwarded-For` giả bị bỏ qua nên mọi request quy về IP thật của Kali → bị bắt lại. Cách lách này chỉ
  còn tác dụng với **IP thật** (botnet, proxy), thứ không control nào ở đây chặn được.
- **Tài khoản vẫn bị chiếm (5/5)**: phát hiện không phải ngăn chặn. Muốn dừng KB1 phải có active response (mục E).
- Module phát `stuffing_suspect` **mỗi cửa sổ 600 s một lần** cho cùng IP: lượt chạy dài 697 s nên có 2 sự kiện
  (lần đầu khi đủ 5 username, lần hai đúng 600,1 s sau khi cờ "đã phát" hết hạn, lúc đó `count` đã là 413).
  Sự kiện đầu 18:18:45.656Z → cảnh báo 100210 lúc 18:18:45.833Z (trễ 0,18 s), tức ngay ở request thứ 5 của
  lượt chạy 697 s, **trước** lần chiếm tài khoản đầu tiên (request thứ 6, `trang`). Có cảnh báo sớm nhưng không ai
  chặn, nên 5 tài khoản vẫn mất: đây là khoảng trống mà active response phải lấp.

**A4. Locust ở After** (Client `192.168.50.20`, 5 phút mỗi lượt):

| Lượt | User | `--typo-rate` | `--relogin-weight` | Request (lỗi) | req/s | Login OK | `wrong_password` | Sự kiện `behavior` | `/auth/login` p95 |
|---|---|---|---|---|---|---|---|---|---|
| D | 20 | 0 | 0 | 1903 (0) | 6,3 | 20 | 0 | 0 từ IP Client (chạy song song với B4) | 560 ms |
| E | 50 | 0,1 | 1 | 5520 (0) | 18,4 | 436 | 32 | **0** | 500 ms |

- Locust ký DPoP chạy được trên lab ở After: 0 lỗi, không có `invalid_dpop`.
- Lượt E so với lượt B lần 2 ở "chỉ phát hiện" (cùng tham số): 18,4 so với 18,1 req/s, login p95 500 so với
  490 ms. Một lượt mỗi bên nên **chưa kết luận được** về chi phí của DPoP + các control; đo chính thức ở tuần 8–9.
- Lượt D: `/auth/login` trung vị 490 ms vì 20 user đăng nhập gần như cùng lúc khi khởi động (băm mật khẩu tranh
  CPU); đăng nhập rải ra như lượt E thì trung vị 85 ms.

### 4.5. Tổng hợp: lách tầng phát hiện thì còn gì chặn (B5, số liệu lab)

| Cách lách | Tầng phát hiện (module + Wazuh level ≥ 10) | Control quyết định còn chặn | Thiệt hại còn lại |
|---|---|---|---|
| KB1 rải IP **giả** qua `X-Forwarded-For` + đánh chậm | Before/chỉ phát hiện: **không thấy** (0 sự kiện, 126 IP) | `TRUST_ANY_XFF=off`: IP giả bị bỏ, quy về 1 IP → phát hiện lại ở request thứ 5 (100210) | Vẫn mất 5/5 tài khoản yếu ở mọi trạng thái: phát hiện ≠ ngăn chặn, cần active response |
| KB1 rải IP **thật** (botnet, proxy) + đánh chậm | Không thấy (suy từ lượt trên; lab không có nhiều IP thật để chạy) | **Không có** — mật khẩu đúng thì đăng nhập được; DPoP không ngăn (kẻ tấn công tự sinh khóa) | Mọi tài khoản mật khẩu yếu/đã lộ. Ngoài phạm vi đồ án: MFA, kiểm mật khẩu lộ, giới hạn theo tài khoản |
| KB1 password spraying trên username có thật | Không thấy ở mức ≥ 10 (chỉ 100202 level 8; C3) | Không có | Tài khoản nào trùng mật khẩu thử thì mất |
| KB2 dò đơn chậm (1 ID / 80 s) | **Không thấy** (0 `bola_suspect`) | `OBJECT_AUTHZ=on`: mọi đơn lạ trả 404 | 0 ở `/api/orders/{id}`; `/invoice` vẫn lộ (lỗ hổng cố ý để minh họa "quên một endpoint") |
| KB2 nhiều tài khoản, mỗi tài khoản dưới ngưỡng (Sybil) | Không thấy (chưa chạy; suy từ cách đếm theo `user_id`) | `OBJECT_AUTHZ=on` | Như trên |
| KB3a token lộ qua Referer | Không có tín hiệu hành vi nào cho kịch bản này | `TOKEN_IN_URL=off` + không còn `unsafe-url`: token không lên URL/Referer; `DPOP=on`: token lộ cũng không dùng được ở máy khác | 0 |
| KB3b phát lại refresh token | rotation-only: thấy ngay (100230); thêm DPoP: không có sự kiện (C2) | `TOKEN_ROTATION` (khai tử family) và `DPOP` (401 ở bước proof) | 0; rotation-only thì nạn nhân phải đăng nhập lại |
| KB4 mass assignment | Before: thấy sau khi đã mất (100261); After: không có sự kiện (C2) | `PROPERTY_AUTHZ=on`: 422 | 0 |

Đọc bảng: bốn control quyết định chặn KB2, KB3a, KB3b, KB4 **bất kể** tầng phát hiện có thấy hay không. **KB1 là
kịch bản duy nhất không có control quyết định nào** — với nó, tầng phát hiện + phản ứng là tất cả, và tầng đó lách
được bằng IP thật + pacing. Đây là giới hạn phải nêu thẳng trong báo cáo cuối.

## 5. Phát hiện trong tuần / điểm cần chốt

### 5.1. Tiêu chí "phát hiện" của đề cương: cảnh báo Wazuh mức ≥ 10 trong 5 phút

Mức luật hiện tại: 100210 = 10, 100220 = 10, 100230 = 12, 100261 = 12 → đạt. **100211 (`login_fail_global`) = 8**
→ một lượt KB1 rải IP mà chỉ nổ 100211 sẽ **không** được tính là "phát hiện" theo định nghĩa đề cương. Chọn một:
(a) giữ mức 8 và báo cáo trung thực là "có cảnh báo mức thấp, không tính phát hiện"; (b) nâng 100211 lên 10 sau
khi baseline (A3) cho thấy nó không báo nhầm. **Đã chốt 2026-11-10: (b)**, kèm điều kiện ở §5.2.

### 5.2. Ba quyết định chốt 2026-11-10 (Bảo + Thiện)

| # | Quyết định | Đã sửa trong repo | Còn phải làm trên lab |
|---|---|---|---|
| 1 | `stuffing_suspect` chỉ đếm username **không tồn tại** (`unknown_user`); `wrong_password` chỉ còn vào `login_fail_global` | `backend/app/behavior.py`, `auth.py`, `test_behavior.py`, `docs/behavior-module.md` §2–§3, `docs/log-format.md`, `docs/scenarios.md` | `git pull` + `up -d --build`; đo A3 rồi mới chốt con số ngưỡng (A5) |
| 2 | Rule 100211 (`login_fail_global`) từ level 8 lên **10** | `deploy/wazuh/minishop_rules.xml`, `test_wazuh_rules.py` | Thiện xác nhận active response gắn theo `<rules_id>` chứ không theo `<level>`; baseline A3 không nổ nhầm 100211; rồi mới cài luật lên Wazuh Server (`docs/lab-setup.md` §9) |
| 3 | Login thiếu/sai DPoP proof ghi dòng `auth` với `login_result: "invalid_dpop"`, **không** vào bộ đếm hành vi | `auth.py`, `logging_json.py`, `test_dpop_server.py`, luật mới 100204 (level 5), `docs/log-format.md` | Cài luật cùng lượt với (2) |

Cài lên lab 2026-11-10 (ảnh `reports/Tuan6/screenshots/P_*`): `ossec.conf` của Wazuh Server **chưa có khối
`<active-response>` nào** (chỉ có mẫu bị comment) → nâng 100211 lên level 10 không chặn nhầm ai; khi Thiện làm E1
phải gắn theo `<rules_id>`. `wazuh-logtest`: `login_fail_global` → 100211 level 10; `invalid_dpop` → 100204 level 5.

Giới hạn mới phải nêu trong báo cáo (hệ quả của quyết định 1): danh sách toàn username có thật (password spraying)
không sinh `unknown_user` nên không nổ `stuffing_suspect`; chỉ còn `login_fail_global` và luật brute force 100202.

Các ảnh `reports/Tuan5/screenshots/B2_*` (chỉ phát hiện, 2026-11-10) chụp **trước** ba thay đổi này: 100211 trong ảnh còn level 8, và
`stuffing_suspect` khi đó đếm cả `wrong_password`. Lượt KB1 đó có 5 username đầu đều là `unknown_user` nên kết quả
không đổi, và ảnh 100211 đã chụp lại với bản mới (`reports/Tuan5/screenshots/B2b_*`).

### 5.3. Điểm mở sau khi chạy After và lách ngưỡng trên lab (2026-11-10)

- **Lần thử bị chặn không có cảnh báo mức cao.** Ở After, KB3b (`DPOP` chặn ở bước proof) và KB4 (`PROPERTY_AUTHZ`
  trả 422) không sinh `refresh_reuse` hay `role_change`; Dashboard lọc level ≥ 10 chỉ thấy KB1 và KB2
  (`reports/Tuan5/screenshots/B4_wazuh_alert_list.png`). Control vẫn chặn đúng, nhưng người vận hành không biết có
  người đang thử. Việc C2.
- **Password spraying.** 20 username có thật × 1 mật khẩu sai từ một IP: không `stuffing_suspect` (toàn
  `wrong_password`), không `login_fail_global` (20 < 50), chỉ có 100202 level 8
  (`reports/Tuan6/screenshots/B5_spray_*`). Việc C3.
