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
- [x] A2. Chốt **hướng** (2026-11-10, Bảo chốt, chờ Thiện xác nhận — §5.4): `stuffing_suspect` chỉ đếm `unknown_user` (§5.2). Đã sửa
  code + test, đo lại trên máy dev (§4.2), cài lên lab.
- [x] A3. (Lab, 2026-11-11, kết quả §4.3) Baseline Locust trên Client VM: 3 lượt × 5 phút (sạch 20 user; 50 user gõ sai 10 %; 50 user gõ sai
  20 %), đếm sự kiện `behavior`, cảnh báo Wazuh level ≥ 8 và status Nginx. Số của lab mới là số đưa vào báo cáo.
- [x] A4. (Lab, 2026-11-11, §4.4) Lặp A3 ở After (`DPOP=on`): 2 lượt, 0 báo động nhầm, 0 lỗi.
- [x] A6. (Lab, 2026-11-11, §4.6) Đo trường hợp A3/A4 chưa phủ: người thật gõ sai **username** (thứ `stuffing_suspect` đang đếm).
  Công cụ xong 2026-11-11: `locust/locustfile.py --username-typo-rate`, `locust/analyze_login_fp.py` (tính số
  username không tồn tại khác nhau nhiều nhất trong một cửa sổ 600 s → một lượt chạy trả lời cho mọi ngưỡng),
  `backend/tests/test_analyze_login_fp.py`. Chạy thử máy dev (50 user, `--relogin-weight 1`, 5 % gõ sai username,
  147 s): 15 username lạ khác nhau từ một IP → ngưỡng 5 **báo nhầm**. Số báo nhầm gần như chỉ phụ thuộc
  λ = (số lần đăng nhập từ IP đó trong 10 phút) × (tỉ lệ gõ sai username); lượt thử này tương đương khoảng
  930 lần đăng nhập / 10 phút, dày hơn nhiều so với một NAT thật. Cần 3 lượt × 11 phút trên lab với tải có lý do.
- [x] A7. (Lab, 2026-11-11, §4.7) Đo ngưỡng ứng viên **8** ở cả ba mặt: còn bắt KB1 chuẩn không, báo nhầm ở tải
  nào, lách cần bao nhiêu IP. Là đầu vào cho A5.
- [x] A5. **Chốt con số ngưỡng (2026-11-11, Bảo chốt, chờ Thiện xác nhận — §5.4): `8 username không tồn tại /
  600 s`, thay cho 5**, dựa trên §4.6–§4.7.
  Đã sửa `.env.example`, `docs/behavior-module.md` §2, `docs/scenarios.md`, `backend/tests/test_behavior.py`.
  `.env` trên lab đã là 8 từ lúc đo. Ngưỡng `login_fail_global` (50 / 60 s) và KB2 (5 / 300 s) giữ nguyên.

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

- [x] **T1.** Có bảng báo động nhầm từ Locust **trên lab** (A3: xong 2026-11-11, §4.3), và ngưỡng trong `.env.example` được chốt lại dựa
  trên bảng đó. Đạt 2026-11-11: ngưỡng KB1 = 8 (A5, §4.7).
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

| Lượt              | Lệnh                                                                                      | Sự kiện behavior                                            | Thiệt hại                           | Control quyết định nào chặn                                                                                                                                                                                |
| ----------------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------- | ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| KB1 rải IP + chậm | `kb1_stuffing.py --xff-ips 125 --delay 1.3` (500 combo, 696 s, 0,7 req/s, 4 tài khoản/IP) | **0** (không `stuffing_suspect`, không `login_fail_global`) | 5/5 tài khoản yếu bị chiếm          | Với **IP giả qua XFF**: `TRUST_ANY_XFF=off` quy mọi request về 1 IP → bị bắt lại (cần chạy B4 để có số). Với **IP thật** (botnet/proxy): **không control nào chặn** — mật khẩu yếu đúng thì đăng nhập được |
| KB2 dò chậm       | `kb2_bola.py --range 1-8 --delay 80 --no-invoice` (641 s, 1 ID / 80 s)                    | **0** (không `bola_suspect`)                                | Before: 8/8 đơn người khác đọc được | `OBJECT_AUTHZ=on` → 404 mọi ID, thiệt hại = 0 dù không phát hiện (trừ `/invoice` cố ý mở)                                                                                                                  |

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

### 4.6. Gõ sai username — LAB (2026-11-11, A6)

Client `192.168.50.20`, 50 user, 11 phút mỗi lượt, trạng thái After, ngưỡng 5 / 600 s. Ảnh `reports/Tuan6/screenshots/B8_*`.

| Lượt | `--username-typo-rate` | `--relogin-weight` | Login OK | Gõ sai username | `stuffing_suspect` thật trên server | Username lạ nhiều nhất trong một cửa sổ 600 s |
|---|---|---|---|---|---|---|
| U1 | 0,02 | 0,1 | 130 | 2 | không | 2 |
| U2 | 0,05 | 0,1 | 140 | 5 | **có**, 19:29:20Z, `count` = 5 (báo nhầm) | 5 |
| U3 | 0,02 | 1 | 846 | 15 | **có**, 19:38:19Z, `count` = 5 (báo nhầm) | 14 |

- **Ngưỡng 5 báo nhầm ở U2**: một IP có khoảng 130 lần đăng nhập / 10 phút với 5 % gõ sai username là đủ chạm đúng 5.
  U1 (2 %) thì không. U3 (đăng nhập dày gấp 6) báo nhầm sau 4,4 phút.
- 0 lỗi Locust, không 429/5xx ở cả ba lượt.
- Cột cuối do `locust/analyze_login_fp.py` tính riêng từng lượt (`--since`/`--until`, 645–659 s dữ liệu, 132 / 145 /
  861 lần login): một ngưỡng T báo nhầm khi cột này ≥ T. Vậy 5 báo nhầm ở U2 và U3; 8 và 10 chỉ báo nhầm ở U3; 15 không
  báo nhầm ở cả ba (U3 sát mép). Lượt phân tích đầu tiên bị gộp nhầm các lượt Locust trước (gõ `--since` thiếu `Z`,
  script cũ hiểu theo giờ máy; đã sửa: thiếu múi giờ = UTC), ảnh sai đã thay.
- Mỗi lượt là một mẫu ngẫu nhiên; U2 ra đúng bằng ngưỡng nên kết luận "5 là sát mép" chắc hơn kết luận "5 chắc chắn
  báo nhầm ở tải này".

**Ba lượt này chưa đủ để gọi một con số là "ngưỡng cuối cùng".** Mỗi lượt là một mẫu; số username lạ trong một
cửa sổ dao động quanh λ = (số lần đăng nhập từ IP đó trong 600 s) × (tỉ lệ gõ sai username). Nếu coi các lần gõ sai
là độc lập (mô hình Poisson — một **giả định**, chưa kiểm bằng lặp lại), xác suất một cửa sổ bất kỳ báo nhầm là:

| λ (username lạ trung bình / cửa sổ) | Tương ứng | T = 5 | T = 8 | T = 10 | T = 12 | T = 15 |
|---|---|---|---|---|---|---|
| 1 | | 0,4 % | 0,0 % | 0,0 % | 0,0 % | 0,0 % |
| 2 | ≈ U1 (kỳ vọng 2,4) | 5,3 % | 0,1 % | 0,0 % | 0,0 % | 0,0 % |
| 3 | | 18,5 % | 1,2 % | 0,1 % | 0,0 % | 0,0 % |
| 5 | | 56,0 % | 13,3 % | 3,2 % | 0,5 % | 0,0 % |
| 7 | ≈ U2 (kỳ vọng 6,7; lượt đo ra 5) | 82,7 % | 40,1 % | 17,0 % | 5,3 % | 0,6 % |
| 14 | ≈ U3 (kỳ vọng 15,6; lượt đo ra 14) | 99,8 % | 96,8 % | 89,1 % | 74,0 % | 43,0 % |

Hệ quả: ở tải U2, ngưỡng 8 vẫn báo nhầm khoảng 40 % số cửa sổ — lượt U2 "qua" được 8 chỉ vì mẫu đó ra thấp hơn kỳ
vọng. Chọn ngưỡng vì thế là chọn **λ thiết kế** (NAT lớn cỡ nào, người dùng đăng nhập dày cỡ nào thì phải chịu được)
rồi tra bảng; phép đo không tự cho ra λ đó, vì `--username-typo-rate` và `--relogin-weight` là đầu vào thí nghiệm.
Cả ba lượt đều đăng nhập dày hơn người thật nhiều: refresh token sống 1 ngày nên một người đăng nhập khoảng 1 lần /
ngày, trong khi U1–U2 là 130–145 lần / 11 phút từ một IP.

### 4.7. Ngưỡng ứng viên 8 — LAB (2026-11-11, A7)

`KB1_FAILED_USERNAMES_THRESHOLD=8` trong `.env` của lab; cửa sổ vẫn 600 s. Đây là số đo làm căn cứ cho A5 (**đã
chốt 8 cùng ngày**, cuối mục). Ảnh `reports/Tuan6/screenshots/B9_*` đến `B12_*`.
Trong các ảnh, `analyze_login_fp.py` in "BÁO NHẦM" khi số username lạ ≥ ngưỡng; ở lượt tấn công dòng đó nghĩa là
"phát hiện được".

**(a) Phát hiện — KB1 chuẩn ở After, một IP, `--delay 0 --dpop`** (ảnh `B9_*`; 500 combo, 41,3 s, 12,1 req/s):

| | Ngưỡng 5 (§4.4, lượt B4) | Ngưỡng 8 |
|---|---|---|
| `stuffing_suspect` nổ ở request thứ | 5 (`count` = 5) | **10** (`count` = 8), 04:46:46.691Z |
| Tài khoản đã mất trước sự kiện | 0 | **1** (`trang`, request 6) |
| Sự kiện → cảnh báo 100210 (level 10) | 0,18 s | 1,02 s |
| `login_fail_global` (100211) | có | có, 3,3 s sau `stuffing_suspect` |
| Tổng tài khoản mất | 5/5 | 5/5 |

- Nâng 5 lên 8 làm cảnh báo đến **sau** lần chiếm đầu tiên thay vì trước. Về thực tế thì không mất thêm: ở
  12,1 req/s, ngưỡng 5 cũng chỉ báo trước `trang` khoảng 0,08 s, không phản ứng nào kịp. Tài khoản kế tiếp (`vy`)
  ở request 96, khoảng 7 s sau sự kiện, với cả hai ngưỡng.
- Phụ thuộc thứ tự file combo (`trang` tình cờ ở dòng 6). Độ trễ Wazuh là một mẫu mỗi bên, và lượt B4 chạy
  `--delay 1.3` nên hai số không so trực tiếp được; số chính thức ở tuần 8–9.

**(b) Báo nhầm — Locust ở After, 50 user, `--relogin-weight 0.1`, Client `192.168.50.20`** (ảnh `B10_*`, `B11_*`):

| Lượt | Thời lượng | `--username-typo-rate` | Login OK / gõ sai username | Username lạ theo từng cửa sổ 10 phút rời nhau | Cửa sổ trượt xấu nhất | `stuffing_suspect` thật (ngưỡng 8) | Wazuh level ≥ 10 |
|---|---|---|---|---|---|---|---|
| V1 | 61 phút | 0,025 | 507 / 14 | 4, 1, 1, 1, 3, 4 | 6 | **0** | 0 |
| V2 | 31 phút | 0,08 | 258 / 20 | 12, 4, 4 | 12 | **1**, 12:56:26.760Z, `count` = 8 | 1 × 100210 |

- 0 lỗi Locust ở cả hai lượt (57 343 và 29 133 request, 15,7 req/s).
- **V1**: khoảng 86 lần login / 10 phút từ một IP (xấp xỉ một NAT 500 người cùng đăng nhập trong một giờ), λ đo
  được 2,3 username lạ / cửa sổ. Ngưỡng 8 không báo nhầm; **ngưỡng 5 sẽ báo nhầm** trên chính dữ liệu này (cửa sổ
  trượt xấu nhất = 6), dù không lát 10 phút rời nào đạt 5 — nên kết luận phải lấy từ cửa sổ trượt. Mô hình Poisson
  ở λ = 2,3 cho xác suất một cửa sổ chạm 5 là 8,4 %, chạm 8 là 0,3 %; "0 báo nhầm" ở đây là một mẫu 61 phút.
- **V2**: ngưỡng 8 **báo nhầm** — IP của một NAT hợp lệ bị gắn nhãn credential stuffing ở level 10; ngưỡng 10
  cũng không cứu được (cửa sổ xấu nhất = 12). Lần báo nhầm xảy ra 180 s sau khi bắt đầu, trong cửa sổ có 118 lần
  login vì 50 user ảo đăng nhập dồn lúc Locust khởi động; hai cửa sổ ổn định sau đó (79 và 72 lần login) chỉ có 4
  username lạ mỗi cái. Vậy V2 cho biết ngưỡng 8 gãy ở khoảng 120 lần login / 10 phút × 8 % gõ sai, **chưa** cho
  biết nó gãy ở tải ổn định 75–80 lần / 10 phút. Đợt đăng nhập dồn giống tình huống đầu ca / đầu giờ học.
- Locust sinh lỗi gõ sai độc lập từng lần (`random.random() < rate`), nên phân bố Poisson ở §4.6 đúng theo cấu
  trúc của bộ mô phỏng; điều lab không kiểm được là người thật có gõ sai độc lập như vậy không.

**(c) Lách — "chỉ phát hiện" (`TRUST_ANY_XFF=on`), `--delay 1.3`, 500 combo** (ảnh `B12_*`):

| Lượt | `--xff-ips` | Kết quả tấn công | IP server thấy | Username lạ nhiều nhất từ một IP / 600 s | `stuffing_suspect` | Login sai nhiều nhất / 60 s | Wazuh level ≥ 10 |
|---|---|---|---|---|---|---|---|
| B1 (ngưỡng 5, mục B) | 125 | 5/500, 694 s | 126 | — | 0 | — | 0 |
| L1 (ngưỡng 8) | 72 | 5/500, 697 s | 72 | 6 | **0** | 44 | **0** |
| L2 (ngưỡng 8) | 50 | 5/500, 695 s | 50 | 9 | **49** (49/50 IP giả) | 44 | 49 × 100210 |

- Nâng ngưỡng 5 lên 8 **hạ chi phí lách từ 125 xuống 72 IP giả** cho cùng 500 combo. Lượt L1 sẽ bị ngưỡng 5 bắt
  (6 ≥ 5).
- L2 bị bắt nhưng **muộn**: sự kiện đầu tiên 14:05:27.192Z, khoảng 500 s sau khi bắt đầu (request thứ 8 của IP giả
  đầu tiên, tức khoảng request 351). Trước đó đã mất 4/5 tài khoản (request 6, 96, 102, 164); tài khoản thứ năm
  (request 441) mất sau cảnh báo vì chưa có active response.
- `login_fail_global` không nổ ở cả hai lượt (44 < 50): ngưỡng tổng là thứ giữ tốc độ ở 0,7 req/s.
- Mốc `M`/`S` của L1 bị ghi sau khi lượt chạy kết thúc; số server của L1 lấy lại bằng `--since 13:30:00Z --until
  13:50:10Z` và khớp Kali (500 lần login, 695 s).

**Tổng hợp cho A5:**

| Ngưỡng | Báo nhầm ở tải V1 (86 login / 10 phút, 2,5 %) | Báo nhầm ở tải V2 (đỉnh 118 login / 10 phút, 8 %) | KB1 chuẩn: tài khoản mất trước cảnh báo | IP giả cần để lách 500 combo |
|---|---|---|---|---|
| 5 | có | có | 0 | 125 |
| 8 | không | có | 1 | 72 |
| 10 | không | có | chưa đo | chưa đo |

**Chốt A5 (2026-11-11, Bảo chốt, chờ Thiện xác nhận — §5.4): ngưỡng 8.** Lý do: hết báo nhầm ở tải thiết kế (V1) trong khi 5 thì không; cái giá phía
phát hiện là 1 tài khoản mất trước cảnh báo — thứ ngưỡng 5 cũng không cứu kịp ở 12 req/s. Không chọn 10 vì nó
không cứu thêm được tải V2 mà còn hạ tiếp chi phí lách. Giới hạn giữ nguyên và phải nêu trong báo cáo cuối: ngưỡng
8 vẫn báo nhầm ở tải V2, và vẫn lách được bằng 72 IP giả (hoặc IP thật) + đánh chậm.

## 5. Phát hiện trong tuần / điểm cần chốt

### 5.1. Tiêu chí "phát hiện" của đề cương: cảnh báo Wazuh mức ≥ 10 trong 5 phút

Mức luật hiện tại: 100210 = 10, 100220 = 10, 100230 = 12, 100261 = 12 → đạt. **100211 (`login_fail_global`) = 8**
→ một lượt KB1 rải IP mà chỉ nổ 100211 sẽ **không** được tính là "phát hiện" theo định nghĩa đề cương. Chọn một:
(a) giữ mức 8 và báo cáo trung thực là "có cảnh báo mức thấp, không tính phát hiện"; (b) nâng 100211 lên 10 sau
khi baseline (A3) cho thấy nó không báo nhầm. **Bảo chốt 2026-11-10, chờ Thiện xác nhận (§5.4): (b)**, kèm điều kiện ở §5.2.

### 5.2. Ba quyết định chốt 2026-11-10 (Bảo chốt, chờ Thiện xác nhận — §5.4)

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

### 5.4. Bàn giao cho Thiện: các quyết định Bảo đã chốt, chờ Thiện xác nhận

Bốn quyết định dưới đây do **Bảo chốt một mình** và đã áp vào repo + lab để kịp đo. Thiện chưa xác nhận; nếu Thiện
không đồng ý điểm nào thì bàn lại và sửa, không coi là đã khóa.

| # | Ngày | Quyết định | Căn cứ | Ảnh hưởng tới phần của Thiện |
|---|---|---|---|---|
| 1 | 2026-11-10 | `stuffing_suspect` chỉ đếm `unknown_user`, bỏ `wrong_password` | §4.2, §5.2 | Luật 100210 không còn nổ với password spraying trên username thật (C3) |
| 2 | 2026-11-10 | Rule 100211 (`login_fail_global`) từ level 8 lên 10 | §5.1, §5.2 | Active response phải gắn theo `<rules_id>`, không theo `<level>`: 100211 không mang IP kẻ tấn công (mục E) |
| 3 | 2026-11-10 | Login thiếu/sai DPoP proof ghi `login_result: "invalid_dpop"`, không vào bộ đếm; luật mới 100204 (level 5) | §5.2 | Thêm một luật trong `deploy/wazuh/minishop_rules.xml` |
| 4 | 2026-11-11 | Ngưỡng KB1 từ 5 lên **8** username không tồn tại / 600 s | §4.6, §4.7 | Nếu E1 chặn IP theo 100210: ngưỡng 8 vẫn báo nhầm ở tải V2 (§4.7), tức vẫn có thể chặn nhầm cả một NAT 15 phút |

Còn mở, cần cả hai cùng quyết: C2, C3, C4 (§2, §5.3).

**Đề xuất chờ Thiện (2026-11-19, Bảo, chưa áp dụng): `/api/orders/{id}/invoice`.** Hiện endpoint này cố ý không
kiểm quyền ở **cả Before lẫn After** (CLAUDE.md §5), nên "After" của KB2 vẫn lộ 20/20 hóa đơn và mỗi lần trình bày
phải giải thích kèm. Đề xuất cho báo cáo cuối: thêm cờ riêng cho `/invoice`, After bảo vệ cả hai endpoint, còn lỗi
"quên một endpoint" demo ở một **trạng thái trung gian** (`OBJECT_AUTHZ=on`, `/invoice` chưa bảo vệ), giống KB3b
trung gian. Giữ được bài học "Wazuh bắt chỗ lớp chặn bị sót" mà After sạch. Báo cáo tuần 5–6 vẫn giữ nguyên trạng
thái hiện tại. Nếu Thiện đồng ý: sửa code + test, cập nhật CLAUDE.md §4–§5, `docs/scenarios.md`, chạy lại KB2 ở
trung gian và After trên lab, chụp lại ảnh.

## 6. Nhận xét của GVHD sau buổi báo cáo tuần 5–6 (2026-11-19)

Bảo ghi lại; cách hiểu từng ý và phân công là đề xuất, chờ Thiện xác nhận.

| # | Nhận xét (nguyên văn) | Cách hiểu | Việc cần làm |
|---|---|---|---|
| G1 | Show rules phân tích hành vi KB1 | Cô muốn thấy luật thật, không chỉ kết quả | Slide: đoạn đếm trong `backend/app/behavior.py` (sorted set Redis theo IP, cửa sổ 600 s, ngưỡng 8; bộ đếm tổng 50/60 s) + XML luật 100210/100211 trong `deploy/wazuh/minishop_rules.xml` + một dòng log `stuffing_suspect` + cảnh báo tương ứng trên Dashboard |
| G2 | Hành vi truy đơn hàng → truy là ai → order có phải của họ hay không | Trình bày rõ chuỗi kiểm ở KB2 | Slide/sơ đồ: token → `sub` = user_id, role đọc từ DB → nạp đơn → đếm nếu không phải chủ → so `order.user_id == user.id` (hoặc staff/manager/admin) → sai thì 404 (`backend/app/routers/orders.py`); luật 100220 ghi `user_id`, `owned_count` |
| G3 | KB3a tại sao mất time – luồng KB3a, hành vi xuất hiện lúc nào – chuyển thành pop-up ads | (a) Vẽ lại luồng, chỉ rõ thời điểm token lộ và thời điểm bị dùng lại; (b) KB3a hiện **chưa có tín hiệu hành vi nào**; (c) đổi ảnh 1×1 thành quảng cáo pop-up cho thực tế hơn. Ý "tại sao mất time" **chưa rõ**, cần hỏi lại cô | Sửa `frontend/public/kb3a/index.html` thành pop-up quảng cáo tải ảnh từ Kali; cân nhắc tín hiệu mới "cùng access token dùng từ 2 IP khác nhau" (chưa chốt) |
| G4 | Nội dung ký DPoP – content đem đi ký là gì, verify cái gì, xem cơ chế DPoP và xoay vòng token | Giải thích đến mức trường dữ liệu | Slide: proof là JWT, header `typ=dpop+jwt`, `alg=ES256`, `jwk` (khóa công khai); payload `htm`, `htu`, `iat`, `jti`, `ath` (hash access token). Server kiểm 8 bước (`backend/app/dpop.py` `verify_proof`) + so thumbprint với `cnf.jkt` của access token / `jkt` lưu cùng refresh token, kiểm **trước** rotation (`backend/app/auth.py` refresh) |
| G5 | Video để báo cáo mỗi 2 tuần | Nộp video demo định kỳ | Quay video demo cho buổi tuần 7–8 (KB Before → After, có Dashboard) |
