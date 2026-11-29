# Báo cáo tuần 8

> **Đây là báo cáo sống của tuần 8.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Tuần 8 bắt đầu sau tuần 7 (`report-week7.md`). Bản đầu viết ngày 2026-11-28: mới có kế hoạch và kịch bản
> video demo, chưa có kết quả đo. Minh chứng (ảnh, log, file đo) để ở `reports/Tuan8/`.
>
> **Quy ước ngày:** file này ghi ngày để theo dõi tiến độ. **Báo cáo gửi cô (docx/pdf) và video thì không ghi ngày**:
> khi chép sang docx, bỏ các mốc ngày trong câu chữ, chỉ giữ thời lượng (giây) và thứ tự sự kiện.

## 1. Mục tiêu tuần

Theo đề cương, tuần 8–9 là **đánh giá Before/After** theo đúng tiêu chí mục 7. Tuần 7 mới đo được thiệt hại và
thời gian chạy script (10 lượt/ô, `report-week7.md` §11). Các số đề cương đòi mà chưa có:

1. Tỷ lệ phát hiện theo cảnh báo Wazuh (mức ≥ 10 trong vòng 5 phút).
2. Thời gian từ request tấn công đầu tiên (log Nginx) → cảnh báo → lúc bị chặn.
3. False positive khi đã bật active response.
4. Độ trễ p95 của API tăng thêm khi bật module.

Ngoài ra: quay **video demo** cho GVHD để dễ theo dõi hệ thống (kịch bản ở §4).

## 2. Kế hoạch cụ thể

| # | Việc | Vì sao (nguồn) | Gợi ý người làm |
| --- | --- | --- | --- |
| H1 | Tỷ lệ phát hiện: đọc `alerts.json` trên Wazuh (.139), mỗi lượt có cảnh báo mức ≥ 10 trong 5 phút hay không, 10 lượt × Before/After | Đề cương mục 7; `measure.py` ghi rõ phần này để tuần 8–9 | Thiện |
| H2 | Thời gian phát hiện và phản ứng: mốc request đầu (log Nginx) → cảnh báo Wazuh → dòng ADD/REVOKE/LOCK, trung vị + min/max | Đề cương mục 7; tuần 7 mới lấy mốc active-responses.log làm xấp xỉ | Cả hai |
| H3 | Incident timeline cho từng KB (một bảng mốc thời gian, như bảng T1 ở week7 §4.8) | Đề cương mục 6 (minh chứng) | Bảo |
| H4 | False positive khi bật đủ After + active response: Locust trên client-vm (.136) với hành vi dễ nhầm (gõ sai, NAT), đếm cảnh báo sai và request hợp lệ bị chặn nhầm | Đề cương mục 7; tuần 6 đo FP khi chưa có active response | Thiện |
| H5 | Độ trễ p95: Locust chạy trên client-vm (không chạy trên máy dev vì tranh CPU, week6), Before vs After, vài lượt mỗi bên | Đề cương MT5; week7 §8 còn để mở | Thiện |
| H6 | Chốt điểm mở C2 của tuần 6: lần thử bị chặn ở After (KB3b 401, KB4 422) không có cảnh báo mức cao, nâng mức hay ghi là đánh đổi | week7 §9 "Còn mở" | Cả hai |
| H7 | Hỏi lại cô ý G3(a) "tại sao mất time" của KB3a | week6 §6, week7 §10/G3 | Bảo |
| H8 | Thiện xác nhận nguyên nhân ảnh `y_KB2_after_orders_401.png` (hoặc bỏ hẳn khỏi báo cáo) | week7 §8 | Thiện |
| H9 | Bảng Before/After hoàn chỉnh kèm phân tích false positive/negative và giới hạn, làm khung cho chương kết quả báo cáo cuối kỳ | Đề cương mục 8; week7 §8 | Cả hai |
| H10 | Quay video demo (kịch bản §4) | Yêu cầu của cô; đề cương để video ở tuần 10, làm sớm bản này để cô góp ý | Cả hai |

Code cho H1, H2, H4, H5 đã viết 2026-11-28 (§2.1); phần còn lại là chạy trên lab theo §2.2. Thứ tự hợp lý: làm H1–H2 và H4–H5 trước vì cần lab chạy lâu, quay video xen vào lúc lab đang ở trạng thái sạch;
H6–H9 làm song song trên giấy.


### 2.1. Code đo đã viết (2026-11-28)

- [x] `attacks/eval_wazuh.py` — đọc lại log thật sau khi đo, chỉ dùng thư viện chuẩn, không SSH:
  - `timing` (H1, H2): với mỗi lượt trong file JSON của `measure.py`, lấy **t0** = lúc lượt bắt đầu
    (`started_utc`, mili giây; `nginx.json` chỉ dùng để xác nhận có request của lượt đó); **cảnh báo** = cảnh báo đầu tiên mức ≥ 10 thuộc luật của KB đó trong
    `alerts.json`; **phản ứng** = dòng `ADD`/`REVOKE`/`LOCK` đầu tiên trong `active-responses.log`. Cửa sổ là 300 s
    kể từ t0 (đề cương mục 7), dừng sớm khi lượt kế tiếp bắt đầu để không tính nhầm cảnh báo của lượt sau. In tỷ
    lệ phát hiện x/10 và trung vị (min–max) của t0→cảnh báo, t0→phản ứng, cảnh báo→phản ứng.
  - `fp` (H4): trong một khoảng chỉ có traffic Locust, đếm cảnh báo mức ≥ 10, lệnh active response, request của IP
    Locust bị 403 (chặn IP) và 429 (rate limit).
  - Luật tính cho từng KB: KB1 = 100210, 100211, 100241 (phản ứng `ADD`); KB2 = 100220 (`REVOKE`); KB3b = 100230
    (không gắn active response); KB4 = 100261 (`LOCK`).
- [x] `locust/compare_p95.py` (H5): đọc các file `*_stats.csv` của Locust, mỗi endpoint lấy p95 từng lượt → trung
  vị (min–max), in chênh lệch After − Before (ms, %) và tỷ lệ lỗi.
- [x] `backend/tests/test_eval_scripts.py`: 7 test với log giả lập đúng định dạng thật (timestamp `+0700` của
  Wazuh, file `.json.gz` đã xoay vòng, dòng bị cắt, IP Locust chạy nền, cảnh báo rơi vào lượt sau). Chạy:
  `cd backend && pytest tests/test_eval_scripts.py`.

Lưu ý khi đọc số: `nginx.json` và `active-responses.log` chỉ ghi tới giây, còn `alerts.json` và `started_utc` ghi tới
mili giây. Vì vậy t0 lấy từ `started_utc` chứ không từ `nginx.json`, và cảnh báo→phản ứng tính theo giây chẵn
(0 = cùng giây).

- [x] **Sửa 2026-11-28 sau lượt đo đầu tiên:** bản đầu lấy t0 từ `nginx.json` (chỉ ghi tới giây). Với KB4 (các lượt
  cách nhau ~2 s) request cuối của lượt trước rơi cùng giây với lượt sau, nên cảnh báo bị tính trùng cho hai lượt
  (KB4-Before ra 10/10 trong khi chỉ có 9 cảnh báo 100261). Đã đổi sang t0 = `started_utc`, phản ứng tìm từ giây của
  cảnh báo, thêm test lặp lại đúng tình huống này (`test_timing_back_to_back_runs`, 8/8 test đạt).

### 2.2. Cách chạy trên lab

**Bước 0 — chuẩn bị (một lần):**

1. `git pull` trên Kali và mini-shop-vm để có hai script mới.
2. Kiểm đồng hồ cả 4 VM khớp nhau (`chronyc tracking`, lệch < 1 s), vì t0 lấy từ Web Server còn cảnh báo lấy từ
   Wazuh Server.
3. Trên Kali tạo thư mục `reports/Tuan8/` trong repo để chứa kết quả.

**H1 + H2 — tỷ lệ phát hiện và thời gian (từ Kali):**

1. Đặt Before trên mini-shop-vm (khối cờ trong `.env`, `up -d --force-recreate nginx api`), rồi trên Kali:
   ```bash
   python3 attacks/measure.py --target https://192.168.50.30 --insecure --runs 10 --kb all --state before \
       --web-ssh mini-shop-vm@192.168.2.181 --reset-account --out reports/Tuan8/measure_before.json
   ```
2. Đặt After rồi:
   ```bash
   python3 attacks/measure.py --target https://192.168.50.30 --insecure --runs 10 --kb all --state after \
       --web-ssh mini-shop-vm@192.168.2.181 --reset-behavior --reset-account --out reports/Tuan8/measure_after.json
   ```
3. Chép log về Kali:
   ```bash
   # Web Server: nginx.json + active-responses.log (file AR cần sudo nên chép ra home trước)
   ssh mini-shop-vm@192.168.2.181 'sudo cp /var/ossec/logs/active-responses.log ~/ar.log && sudo chown $USER ~/ar.log'
   scp mini-shop-vm@192.168.2.181:/var/log/minishop/nginx.json mini-shop-vm@192.168.2.181:ar.log reports/Tuan8/
   # Wazuh Server: chỉ lấy cảnh báo của mini shop (luật 1002xx) cho nhẹ
   ssh -t wazuh-user@192.168.2.139 "sudo grep -h '\"id\":\"1002' /var/ossec/logs/alerts/alerts.json > ~/alerts_minishop.json"
   scp wazuh-user@192.168.2.139:alerts_minishop.json reports/Tuan8/
   ```
   Nếu lượt đo kéo qua nửa đêm (giờ VN), phần trước nửa đêm đã nằm trong file xoay vòng
   `/var/ossec/logs/alerts/<năm>/<Tháng>/ossec-alerts-<ngày>.json.gz`: lấy thêm bằng `zgrep` và truyền cả hai file.
4. Tính:
   ```bash
   python3 attacks/eval_wazuh.py timing \
       --measure reports/Tuan8/measure_before.json reports/Tuan8/measure_after.json \
       --nginx reports/Tuan8/nginx.json --alerts reports/Tuan8/alerts_minishop.json --ar reports/Tuan8/ar.log \
       --out reports/Tuan8/timing.json
   ```
   Kết quả kỳ vọng để đối chiếu: Before gần như 0/10 (module hành vi tắt) trừ KB4 vì `role_change` vẫn sinh 100261;
   After KB1, KB2 ≈ 10/10; KB3b After 0/10 vì DPoP chặn trước bước phát hiện tái sử dụng (đúng điểm mở H6).

**H4 — false positive khi bật active response (client-vm):**

1. Đặt After, gỡ chặn IP, xóa `behavior:*`, Kali **không** chạy gì trong lúc đo.
2. Ghi mốc `date -u +%FT%TZ`, chạy trên client-vm:
   ```bash
   cd ~/DoAnCN/locust && locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 11m \
       --typo-rate 0.1 --relogin-weight 1 --csv results/fp_after
   ```
   Ghi mốc kết thúc.
3. Chép log như bước 3 ở trên, rồi:
   ```bash
   python3 attacks/eval_wazuh.py fp --since <mốc đầu> --until <mốc cuối> --client-ip 192.168.50.20 \
       --nginx reports/Tuan8/nginx.json --alerts reports/Tuan8/alerts_minishop.json --ar reports/Tuan8/ar.log \
       --out reports/Tuan8/fp_after.json
   ```
   Nếu có `ADD 192.168.50.20` thì đó là chặn nhầm cả máy client 15 phút: ghi vào §6 và gỡ chặn trước lượt sau.

**H5 — p95 (client-vm):**

1. Mỗi trạng thái chạy 3 lượt cùng tham số, không chạy tấn công song song, đổi trạng thái thì `up -d --force-recreate`:
   ```bash
   locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 5m --csv results/before_1   # _2, _3
   locust -f locustfile.py --host https://192.168.50.30 --headless -u 50 -r 5 -t 5m --csv results/after_1    # _2, _3
   ```
2. So:
   ```bash
   python3 compare_p95.py --before results/before_{1,2,3}_stats.csv --after results/after_{1,2,3}_stats.csv \
       --out ../reports/Tuan8/p95.json
   ```
   Lấy dòng `Aggregated` và `POST /api/auth/login` (endpoint chịu thêm DPoP + module hành vi) đưa vào bảng.

## 3. Tiêu chí hoàn thành tuần 8

- [x] **T1.** Có tỷ lệ phát hiện (H1) cho KB1, KB2, KB3b, KB4 ở cả Before/After, 10 lượt/ô. Đạt 2026-11-28 (§5.1).
- [x] **T2.** Có thời gian request đầu → cảnh báo → phản ứng (H2), trung vị + min/max. Đạt 2026-11-28 (§5.1).
- [x] **T3.** Có bảng false positive khi bật active response (H4). Đạt 2026-11-28 (§5.2).
- [x] **T4.** Có p95 Before/After đo trên client-vm (H5). Đạt 2026-11-28 (§5.3).
- [ ] **T5.** Có video demo hoàn chỉnh (H10).

## 4. Kịch bản video demo (khoảng 14 phút)

### 4.1. Chuẩn bị trước khi quay

Quay theo hai đợt: **đợt 1 toàn bộ cảnh Before**, rồi đổi cờ một lần, **đợt 2 toàn bộ cảnh After**; khi dựng thì
ghép lại theo từng KB. Làm vậy chỉ đổi `.env` hai lần thay vì mười lần.

**Kết nối (đều qua jump host BaoTran@100.107.28.55):**

- Kali `192.168.2.154`: terminal chạy script tấn công và collector KB3a.
- mini-shop-vm `192.168.2.181`: SSH kèm `-D 1080` để Chrome trỏ SOCKS `127.0.0.1:1080` mở `https://192.168.50.30`;
  một terminal `sudo tail -f /var/ossec/logs/active-responses.log`, một terminal
  `tail -f /var/log/minishop/app.json | grep behavior`.
- wazuh-user@`192.168.2.139`: SSH kèm `-L 8443`, mở Dashboard ở `https://127.0.0.1:8443`, lưu sẵn bộ lọc
  `rule.id: 1002*` và `rule.level >= 10`, khoảng thời gian Last 15 minutes.
- client-vm `192.168.2.136`: chỉ cần nếu muốn chiếu Locust chạy nền (cảnh tùy chọn).

**Bố cục màn hình:** chia đôi, trái là Kali, phải là log mini-shop-vm hoặc Dashboard. Theo đề cương mục 6: terminal
nền sáng chữ tối, chữ cỡ lớn (16–18 pt).

**Reset trước mỗi cảnh** (đã có trong `attacks/measure.py` và `docs/lab-setup.md`):

1. Gỡ chặn IP Kali: làm trống `~/DoAnCN/deploy/nginx/blocklist.map` rồi `docker exec minishop-nginx-1 nginx -s reload`.
2. Xóa bộ đếm hành vi `behavior:*` trong Redis (không đụng `rt:`, `family:`, `dpop_jti:`), nếu không KB1 After lần
   hai sẽ không bị chặn vì cảnh báo chỉ nổ 1 lần/600 s.
3. Mở khóa và hạ role `trang` về customer trước KB4.
4. Đổi trạng thái: sửa khối cờ trong `.env` theo profile Before/After rồi
   `docker compose --env-file .env -f deploy/docker-compose.yml up -d --force-recreate nginx api` (KB3a cần cả Nginx
   vì `TOKEN_IN_URL` đổi header Referrer-Policy).
5. Kiểm nhanh: `curl -k https://192.168.50.30/health` từ Kali trả 200, và `curl -skI .../kb3a/` có hoặc không có
   `unsafe-url` đúng trạng thái.

Dùng snapshot VM trạng thái sạch trước đợt quay, để lỡ tay thì quay lại nhanh.

### 4.2. Các cảnh

Mỗi KB đi theo cùng một nhịp để cô dễ theo: **tấn công Before thành công → bật control → tấn công After bị chặn →
Wazuh cảnh báo → active response**. Mỗi cảnh mở bằng một dòng chữ trên màn hình (ví dụ "KB2 – BOLA – Before") và góc
phải ghi trạng thái Before/After. Lệnh tấn công đều chạy từ Kali trong thư mục repo:
`python3 attacks/kbX_....py --target https://192.168.50.30 --insecure`, thêm `--dpop` ở After.

| # | Cảnh | Thời lượng | Màn hình | Thao tác | Lời thoại (ý chính) |
| --- | --- | --- | --- | --- | --- |
| 0 | Mở đầu | 0:45 | Slide tiêu đề | Tên đề tài, 2 SV, GVHD | "API bị lạm dụng và token bị đánh cắp thường không ai biết. Nhóm dựng mini shop, tấn công từ Kali, phát hiện bằng Wazuh và phản ứng tự động, so Before/After." |
| 1 | Hệ thống hoạt động thế nào | 1:30 | Slide Hình 1 (topology) | Chỉ lần lượt 4 VM và mũi tên luồng log | "Request đi qua Nginx vào API. API và module hành vi ghi log JSON, Wazuh agent gửi về Wazuh Server. Luật 1002xx nổ thì Wazuh ra lệnh cho agent chạy `block_ip.sh` (chặn IP 15 phút) hoặc `revoke_session.sh` (thu hồi token, khóa tài khoản)." |
| 2 | Before và After là gì | 0:45 | mini-shop-vm | `grep` khối cờ trong `.env` | "Hai trạng thái chỉ khác nhau ở cờ cấu hình, không đổi mã nguồn: OBJECT_AUTHZ, PROPERTY_AUTHZ, TOKEN_ROTATION, DPOP, TOKEN_IN_URL, TRUST_ANY_XFF." |
| 3 | KB1 – Credential stuffing | 2:30 | Trái Kali, phải active-responses.log rồi Dashboard | Before: chạy `kb1_stuffing.py`, dừng ở kết quả 5 tài khoản bị chiếm. After: chạy lại kèm `--dpop`, chỉ vào chỗ chuyển sang 403 (khoảng request 16), dòng `ADD` trong log, cảnh báo 100210 trên Dashboard, `curl /health` 403. Chèn ảnh T1 cho phần tự gỡ sau 900 s | "500 cặp tài khoản bị lộ. Before mất 5 tài khoản, không ai biết. After: sau 8 username không tồn tại từ một IP, module phát `stuffing_suspect`, Wazuh nổ 100210 và chặn IP cùng giây. Vẫn mất 1 tài khoản nằm trước ngưỡng, đây là giới hạn của phát hiện theo ngưỡng." |
| 4 | KB2 – BOLA | 2:00 | Trái Kali, phải log hành vi + active-responses.log | Before: `kb2_bola.py` đọc 20/20 đơn. After: 19 đơn lạ trả 404, `bola_suspect` sau 5 đơn lạ, 100220, `REVOKE` cùng giây, Kali nhận 401. Cuối cảnh chỉ vào `/invoice` vẫn lộ 20 | "User `trang` đổi số ID để đọc đơn người khác. After kiểm quyền sở hữu: truy đơn, truy là ai, đơn có phải của họ không. Endpoint invoice cố ý bỏ quên kiểm quyền để cho thấy module hành vi vẫn bắt được và thu hồi token." |
| 5 | KB3a – Token lộ qua Referer | 2:00 | Chrome (SOCKS) bên trái, collector trên Kali bên phải | Kali chạy `kb3a_collector.py` cổng 8443. Before: mở link `/kb3a/?access_token=...`, quảng cáo pop-up hiện, collector in token và replay `GET /api/me` 200. After: mở lại, collector chỉ thấy origin, không replay. Mở DevTools → Network để cô thấy header Referer | "Token lộ ngay lúc trang tải ảnh quảng cáo từ máy kẻ tấn công, và bị dùng lại ngay lúc collector nhận được. After bỏ token khỏi URL và bỏ `unsafe-url`, nên không còn gì để lộ." |
| 6 | KB3b – Dùng lại refresh token | 1:30 | Kali | Before: `kb3b_refresh_reuse.py` lấy được token mới. After: 401 ở bước DPoP, nạn nhân vẫn giữ phiên. Nếu đủ thời gian: trạng thái chỉ bật rotation để thấy 100230 (level 12) | "Có cookie refresh bị lộ nhưng không có khóa riêng của trình duyệt. Server kiểm chữ ký DPoP trước bước xoay vòng, nên chặn kẻ tấn công mà không làm nạn nhân mất phiên." |
| 7 | KB4 – Mass assignment | 1:30 | Kali, rồi active-responses.log | Before: `PATCH /api/me` kèm `role: admin` trả 200, đọc được 5 đơn người khác, 100261 nổ, `LOCK` user 21. After: 422, role giữ customer | "Một request là lên admin. After chỉ nhận `full_name` và `email`. Khóa tài khoản không trả lại role, nên control chính vẫn là PROPERTY_AUTHZ." |
| 8 | Kết quả đo 10 lượt | 1:00 | Slide bảng §11 tuần 7 (và số tuần 8 nếu đã có) | Bảng Before/After, trung vị + min/max | "Mỗi ô chạy 10 lượt bằng `measure.py`. Cột cuối là control quyết định của từng KB." |
| 9 | Giới hạn và việc tiếp theo | 0:45 | Slide | 4 gạch đầu dòng | "Password spraying trên username thật chỉ nổ level 8; KB3a không có tín hiệu hành vi; phát hiện theo ngưỡng lách được bằng chạy chậm; tuần 8–9 đo thời gian cảnh báo, false positive và p95." |

Tổng khoảng 14 phút 15 giây. Nếu cần rút còn 10 phút: bỏ cảnh 2 (nói gộp vào cảnh 1) và phần rotation-only ở cảnh
6, cắt phần chờ script chạy (KB1 Before mất khoảng 65 s, tua nhanh x4).

**Câu hỏi còn mở:** cô có giới hạn độ dài video không? Đề cương chỉ có KB1–KB3, có giữ KB4 trong video không?

### 4.3. Mẹo quay

- Quay từng cảnh thành file riêng (OBS), lồng tiếng sau; lỗi thì chỉ quay lại cảnh đó.
- Khi Kali in kết quả, dừng hình 2–3 giây và khoanh đỏ dòng quan trọng (số tài khoản bị chiếm, 403, 401, 422).
- Dashboard Wazuh hiển thị giờ VN còn log active response là UTC: ghi chú "UTC+7" trên màn hình để cô không thấy
  lệch giờ.
- Che `X-Internal-Key`, nội dung `.env` ngoài khối cờ, và đường dẫn khóa JWT nếu lọt vào khung hình.
- Video gửi cô không có ngày: không nói ngày, không ghi ngày trên chữ chèn. Log và Dashboard có mốc ngày giờ sẵn,
  nếu muốn bỏ thì cắt khung chỉ còn phần giờ.
- Không ngồi chờ 15 phút tự gỡ chặn: dùng ảnh T1 đã có (`T1_KB1_after_ar_4_log_add_remove_900s.png`).

### 4.4. Sau khi quay

- [ ] Xem lại toàn bộ, kiểm mỗi KB đều có đủ Before, After, cảnh báo và phản ứng (KB3a không có cảnh báo, nói rõ là
  cố ý).
- [ ] Phụ đề tiếng Việt cho các câu chính.
- [ ] Trả lab về snapshot sạch để tiếp tục đo tuần 8.
- [ ] Ghi link video vào mục 5 của file này.

## 5. Kết quả đã có

Đo trên lab ngày 2026-11-28, tối thứ Bảy (giờ VN). Số liệu thô và file kết quả ở `reports/Tuan8/`:
`measure_before.json`, `measure_after.json` (+ `*_log.txt`), `nginx.json.gz`, `alerts_minishop.json` (chỉ luật 1002xx),
`ar_log.txt`, `*_stats.csv` (Locust), và kết quả tính: `timing.json`, `fp_after.json`, `p95.json`. Thứ tự chạy: After
(đợt 1) → false positive (đợt 2) → Before (đợt 1) → p95 Before → p95 After (đợt 3). Một lượt chạy nhầm `--state before`
trên cấu hình After đã bị hủy, không dùng (§6).

### 5.1. Thiệt hại, tỷ lệ phát hiện và thời gian (H1, H2)

10 lượt mỗi ô. Thời gian ghi trung vị (min–max), đơn vị giây. "Phát hiện" = có cảnh báo mức ≥ 10 của luật thuộc KB đó
trong 5 phút kể từ lúc lượt bắt đầu.

| KB | Trạng thái | Thiệt hại (10 lượt) | Thời gian lượt | Phát hiện | t0 → cảnh báo | t0 → phản ứng | Cảnh báo → phản ứng |
| --- | --- | --- | --- | --- | --- | --- | --- |
| KB1 | Before | 5/5 tài khoản bị chiếm mỗi lượt | 64,69 (64,46–65,19) | 0/10 | — | — | — |
| KB1 | After | 1 tài khoản mỗi lượt, rồi IP bị chặn | 28,7 (28,08–29,25) | **10/10** (100210) | 2,45 (1,5–3,21) | 2,16 (1,2–2,96) `ADD` | 0 (cùng giây) |
| KB2 | Before | 20/20 đơn lạ đọc được | 4,72 (4,69–4,8) | 0/10 | — | — | — |
| KB2 | After | 0 đơn lạ (19 × 404); `/invoice` vẫn lộ 17–20 (cố ý) | 5,12 (5,08–5,21) | **10/10** (100220) | 1,51 (1,02–2,61) | 1,2 (0,72–2,33) `REVOKE` | 0 (cùng giây) |
| KB3b | Before | dùng lại refresh token thành công 10/10 | 2,23 (2,22–2,29) | 0/10 | — | — | — |
| KB3b | After | 401 (DPoP) 10/10, nạn nhân giữ phiên | 2,28 (2,26–2,34) | 0/10 | — | — | — |
| KB4 | Before | leo quyền customer→admin 9/10 | 0,32 (0,19–0,41) | **9/10** (100261) | 0,57 (0,26–2,03) | 0,07 (−0,34–1,53) `LOCK` | 0 (cùng giây) |
| KB4 | After | 422 10/10, role giữ nguyên | 0,26 (0,25–0,28) | 0/10 | — | — | — |

Đọc bảng:

- **KB1, KB2 After phát hiện 10/10**, cảnh báo đến sau khoảng 1,5–2,5 s và active response chạy **cùng giây** với
  cảnh báo. Before 0/10 vì module hành vi tắt (`BEHAVIOR_MODULE=off`) nên không có sự kiện để Wazuh tương quan.
- **KB4 Before 9/10 = mọi lần leo quyền thành công đều bị phát hiện.** Lượt thứ 10 không leo quyền được vì tài khoản
  còn bị khóa từ lượt 9 (đua thời gian với lệnh `LOCK`, giống tuần 7), nên không có `role_change` để cảnh báo. Lớp
  Wazuh chạy độc lập với cờ Before của app. "t0 → phản ứng" có giá trị âm nhỏ vì `active-responses.log` chỉ ghi tới
  giây (dòng `LOCK` ghi giây chẵn trước mili giây của t0).
- **KB3b, KB4 After 0/10 là đúng thiết kế nhưng là điểm cần nêu:** control chặn ngay từ đầu (401 ở bước DPoP, 422 ở
  whitelist), nên không còn sự kiện mức ≥ 10. Người vận hành không thấy có người đang thử (điểm mở H6).
- KB1 After vẫn mất 1 tài khoản mỗi lượt: tài khoản đó nằm trước ngưỡng 8 username không tồn tại (giới hạn của phát
  hiện theo ngưỡng, giống tuần 7).

### 5.2. False positive khi bật đủ After + active response (H4)

Locust trên client-vm (192.168.50.20), 50 user, 11 phút, có gõ sai mật khẩu (`--typo-rate 0.1`) và đăng nhập lại
(`--relogin-weight 1`); Kali không chạy gì. Khoảng đo 14:47:06Z → 14:59:36Z.

| Chỉ số | Kết quả |
| --- | --- |
| Request hợp lệ (nginx.json) | 12.007 (Locust: 11.788, 0 lỗi) |
| Bị chặn 403 (chặn IP) | **0** |
| Bị 429 (rate limit) | **0** |
| Cảnh báo mức ≥ 10 (báo nhầm) | **0** |
| Active response chạy nhầm (ADD/REVOKE/LOCK) | **0** |
| Cảnh báo mức thấp hơn | 8 × 100202 (level 8, "10+ login sai trong 2 phút từ một IP") |

8 lần 100202 là báo nhầm sau NAT đã biết (C4 tuần 7): 50 user chung một IP gõ sai đủ 10 lần trong 2 phút. Vì đã chốt
**không** gắn active response cho 100202 nên không có request hợp lệ nào bị chặn. Nếu gắn, cả client-vm đã bị chặn
15 phút.

### 5.3. Độ trễ p95 Before/After (H5)

Locust trên client-vm, 50 user, `-r 5`, 5 phút/lượt, 3 lượt mỗi trạng thái, không có tấn công song song. p95 (ms),
trung vị (min–max) qua 3 lượt. 0 lỗi ở cả 6 lượt.

| Endpoint | Before | After | Chênh |
| --- | --- | --- | --- |
| **Toàn bộ (Aggregated)** | 19 (17–20) | 22 (18–23) | **+3 ms (+15,8%)** |
| GET /api/products | 8 (8–9) | 9 (9–9) | +1 ms |
| GET /api/me | 10 (10–11) | 13 (13–15) | +3 ms |
| GET /api/orders/{id} | 16 (15–19) | 20 (19–21) | +4 ms |
| GET /api/me/orders | 19 (18–20) | 23 (22–24) | +4 ms |
| POST /auth/refresh | 35 (29–50) | 16 (15–21) | −19 ms |
| POST /auth/logout | 205 (160–250) | 290 (240–320) | +85 ms |
| POST /auth/login | 630 (570–700) | 790 (640–930) | +160 ms (+25,4%) |

- Các API đọc dữ liệu chậm thêm **1–4 ms** ở p95: chi phí kiểm DPoP proof (ES256), kiểm quyền sở hữu và ghi sự kiện
  hành vi vào Redis.
- `/auth/login` chậm thêm khoảng 160 ms nhưng chỉ có 50 request/lượt (p95 ≈ request thứ 48), khoảng min–max hai bên
  chồng nhau (570–700 và 640–930), nên con số này **nhiễu**; login vốn chậm (~0,5 s) vì băm mật khẩu.
- `/auth/refresh` After nhanh hơn: chưa giải thích được, cần xem lại (có thể do khác đường xử lý khi bật rotation).
- `/auth/logout` Before chỉ có 2 lượt: CSV lượt `before_1` được ghi trước khi user đăng xuất lúc dừng, nên thiếu dòng
  logout.

### 5.4. Chốt H6 (2026-11-29): cảnh báo cho lần thử bị control chặn ở After

**Quyết định:** thêm 2 sự kiện "gần như không thể báo nhầm" và 2 luật Wazuh level 12, **chỉ cảnh báo, không gắn active
response**. Căn cứ: đề cương mục 5, KB3 After ghi "có DPoP thì token bị đánh cắp bị từ chối ngay (401); **đều có cảnh
báo**", mà §5.1 cho thấy KB3b After 0/10.

| Sự kiện (behavior) | Ghi ở đâu, khi nào | Luật | Vì sao gần như không báo nhầm |
| --- | --- | --- | --- |
| `refresh_key_mismatch` | `auth.py` `/auth/refresh`, `DPOP=on`, refresh token **đã gắn khóa** gửi **không kèm** header DPoP hoặc kèm proof ký bằng **khóa khác** | 100231 (level 12, T1550.001) | Trình duyệt thật giữ khóa không xuất được và luôn gửi proof. Proof có mặt nhưng hỏng (lệch giờ, jti lặp) **không** ghi |
| `mass_assignment_attempt` | `me.py` `PATCH /api/me`, `PROPERTY_AUTHZ=on`, bị 422 vì có **cột của User ngoài whitelist** (`role`, `username`, ...) | 100262 (level 12, T1098) | Frontend chỉ gửi `full_name`, `email`. Trường lạ không phải cột hoặc sai giá trị trường được phép **không** ghi |

Không gắn active response vì control đã chặn rồi: với KB3b, khai tử family sẽ làm nạn nhân mất phiên (đúng điều DPoP
tránh được); với KB4, khóa tài khoản vì một request 422 là quá tay. Không khai tử, không khóa = không đổi hành vi
Before/After của app, chỉ thêm dòng log.

**Code (2026-11-29):** `backend/app/auth.py`, `backend/app/routers/me.py`, `backend/app/logging_json.py`,
`deploy/wazuh/minishop_rules.xml`, `attacks/eval_wazuh.py` (KB3b tính thêm 100231, KB4 tính thêm 100262),
`docs/log-format.md`. Test: thêm/sửa 5 file test, **322/322 test backend đạt** (trước đó 310).

**Còn lại:** deploy lên lab và đo lại KB3b, KB4 After 10 lượt. Kết quả mong đợi: KB3b After 10/10 (100231), KB4 After
10/10 (100262), thiệt hại không đổi (vẫn 401, 422). Đo lại p95 không cần: hai sự kiện chỉ ghi khi request đã bị từ chối,
Locust không bao giờ đi vào hai nhánh này.

### 5.5. Ảnh (`reports/Tuan8/screenshots/`)

| Ảnh | Nội dung |
| --- | --- |
| `D1_before_measure_summary.png` | Bảng thời gian 10 lượt Before |
| `D1_after_measure_summary.png` | Bảng thời gian 10 lượt After |
| `D1_after_measure_metrics.png` | Thiệt hại từng lượt After |
| `D2_fp_after_locust_percentiles.png` | Locust đợt false positive (cắt dòng `date -u` khi đưa vào báo cáo gửi cô) |
| `D3_p95_before_3_locust.png` | Locust p95 lượt Before thứ 3 |
| `D3_p95_after_3_locust.png` | Locust p95 lượt After thứ 3 |
| `y_D2_fp_start_time.png` | Chỉ có mốc giờ bắt đầu đợt 2 (không dùng) |

Số trong ảnh Locust lệch nhẹ so với `*_stats.csv` (ảnh tính cả request đăng xuất lúc dừng); bảng §5.3 lấy từ CSV.

## 6. Vấn đề gặp phải và cách xử lý

| # | Vấn đề | Nguyên nhân | Cách xử lý |
| --- | --- | --- | --- |
| 1 | Chạy `measure.py --state before` khi `.env` đang là After | Chưa đổi cờ trước khi chạy | Hủy lượt đó, cất file vào `reports/Tuan8/_sai/`, chạy After trước rồi đổi sang Before. Không dùng được làm After vì thiếu `--dpop` (mọi login 401 ngay, không kiểm được control nào) |
| 2 | measure.py hỏi mật khẩu SSH mỗi lượt | Kali chưa có khóa SSH sang mini-shop-vm | `ssh-copy-id mini-shop-vm@192.168.2.181` |
| 3 | `sudo: a terminal is required` khi lấy `active-responses.log` | `ssh` không có `-t` | Dùng `ssh -t` |
| 4 | `locust/results/` và `ar.log` không lên Git | `.gitignore` bỏ qua `locust/results/` và `*.log` | Chép CSV vào `reports/Tuan8/`, đổi tên `ar.log` → `ar_log.txt` |
| 5 | `nginx.json` 56 MB | Log toàn bộ request của các đợt đo | Chỉ commit `nginx.json.gz` (1,5 MB). Commit "Tuần 8: đo after" đã lỡ đẩy bản chưa nén, file vẫn nằm trong lịch sử Git (không ảnh hưởng chạy, chỉ làm repo nặng hơn) |
| 6 | KB4-Before bị tính 10/10 trong khi chỉ có 9 cảnh báo | t0 lấy từ nginx.json (chỉ ghi tới giây), các lượt KB4 cách nhau ~2 s | Sửa `eval_wazuh.py` (§2.1) |

## 7. Việc còn lại

- [x] H6: đã chốt 2026-11-29 là thêm 2 tín hiệu + 2 luật (§5.4). Code + test xong.
- [ ] H6: deploy lên lab và đo lại KB3b, KB4 After 10 lượt (§5.4).
- [ ] Xem lại vì sao `/auth/refresh` After nhanh hơn Before (§5.3).
- [ ] H3: incident timeline từng KB (lấy từ `timing.json`, chọn một lượt tiêu biểu).
- [ ] H7, H8: hỏi lại cô G3(a); Thiện xác nhận ảnh `y_KB2_after_orders_401.png`.
- [ ] H9: bảng Before/After cuối cùng cho báo cáo gửi cô (bỏ ngày).
- [ ] H10: quay video demo theo §4.
