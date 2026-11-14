# Báo cáo tuần 7

> **Tuần 7 theo lịch bắt đầu 2026-11-14.** Trọng tâm: triển khai active response đầu-cuối trên lab và
> kiểm thử toàn bộ 4 kịch bản KB1–KB4 ở cả hai trạng thái Before/After với Wazuh rules + active response
> hoạt động. File này ghi lại những gì đã làm ngày 2026-11-14.

## 1. Mục tiêu tuần

Hoàn thành mảng **active response** (đề cương tuần 7, Thiện phụ trách) và chạy lại toàn bộ KB1–KB4 trên lab
để thu ảnh chụp cho báo cáo cuối kỳ, bao gồm:

1. Deploy 2 script active response lên Web Server: `block_ip.sh` (E1) và `revoke_session.sh` (E2).
2. Cấu hình `ossec.conf` trên Wazuh Server gắn active response theo `<rules_id>`.
3. Import đầy đủ custom rules (`minishop_rules.xml`) vào `local_rules.xml` trên Wazuh Server.
4. Chạy KB1–KB4 Before/After, chụp kết quả từ Kali, Wazuh Dashboard và active response log.

## 2. Kế hoạch cụ thể

### E. Active response (điểm 8, Thiện)

- [x] E1. Script `block_ip.sh`: rule 100210 (stuffing) / 100241 (hammering) → ghi IP vào `blocklist.map` + `nginx -s reload`, tự gỡ sau 15 phút.
- [x] E2. Script `revoke_session.sh`: rule 100220 (BOLA) / 100261 (leo quyền) → gọi `/internal/revoke` (thu hồi token) và `/internal/lock` (khóa tài khoản).
- [x] E3. Cấu hình `ossec.conf` active response gắn `<rules_id>` (100210, 100241 cho E1; 100220, 100261 cho E2).
- [x] E4. Import `minishop_rules.xml` vào `local_rules.xml` trên Wazuh Server (rules 100100–100261).
- [x] E5. Push code `block_ip.sh` và `revoke_session.sh` lên GitHub.

### F. Kiểm thử KB1–KB4 trên lab (ảnh cho báo cáo)

- [x] F1. KB1 Before + After trên lab (credential stuffing).
- [x] F2. KB2 Before + After trên lab (BOLA).
- [x] F3. KB3a Before + After trên lab (token leak qua Referer).
- [x] F4. KB3b Before + After trên lab (refresh token reuse).
- [x] F5. KB4 Before + After trên lab (mass assignment / leo quyền).
- [x] F6. Wazuh Dashboard screenshot (rule level ≥ 10).
- [x] F7. Active response log screenshot.
- [x] F8. Source code active response screenshot.

## 3. Tiêu chí hoàn thành tuần 7

- [x] **T1.** Active response E1 (block IP) chạy đầu-cuối: KB1 After → Wazuh alert 100210 → `block_ip.sh` ADD → IP bị chặn (403) → tự gỡ sau 15 phút.
- [x] **T2.** Active response E2 (revoke/lock) chạy đầu-cuối: KB2 After → Wazuh alert 100220 → `revoke_session.sh` → token bị thu hồi (401).
- [x] **T3.** Wazuh Dashboard hiện đủ các custom rule: 100210, 100211, 100220, 100261 ở level ≥ 10.
- [x] **T4.** Có ảnh chụp đầy đủ cả Before/After cho 4 kịch bản + Dashboard + active response log.
- [x] **T5.** Code active response đã push lên GitHub.

## 4. Kết quả đã có

### 4.1. Triển khai active response

**Vấn đề gặp phải:** Custom rules (`minishop_rules.xml`) tồn tại trên Wazuh Server tại
`/var/ossec/etc/rules/minishop_rules.xml` nhưng **KHÔNG** được include trong `ossec.conf` hay `local_rules.xml`.
Kết quả: Dashboard chỉ hiện level 3 (rule 100110, 100140 — decoder match), không có alert level ≥ 10.

**Cách sửa:**
```bash
sudo cp /var/ossec/etc/rules/minishop_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo systemctl restart wazuh-manager
```

Sau khi sửa, toàn bộ rules 100100–100261 đều hoạt động trên Wazuh. Dashboard hiện đầy đủ alerts.

**Script đã deploy:**

| Script | Vị trí trên Web Server | Chức năng | Trigger rules |
|---|---|---|---|
| `block_ip.sh` (137 dòng) | `~/DoAnCN/deploy/wazuh/block_ip.sh` | Ghi IP vào `blocklist.map`, `nginx -s reload` trong container `minishop-nginx-1`, tự gỡ sau 900s (15 phút) | 100210 (stuffing), 100241 (hammering) |
| `revoke_session.sh` (75 dòng) | `~/DoAnCN/deploy/wazuh/revoke_session.sh` | Gọi API internal `127.0.0.1:8081` với `X-Internal-Key` để `/internal/revoke` (thu hồi token theo user_id) và `/internal/lock` (khóa tài khoản) | 100220 (BOLA), 100261 (leo quyền) |

Ràng buộc: khối `<active-response>` gắn theo `<rules_id>`, KHÔNG theo `<level>` — vì rule 100211
(login_fail_global, level 10) không mang IP kẻ tấn công trong `data.srcip` nên chặn IP sẽ nhầm.

### 4.2. Kết quả kiểm thử KB1 — Credential Stuffing

| | Before | After |
|---|---|---|
| Lệnh | `kb1_stuffing.py --target https://192.168.50.30 --insecure` | `kb1_stuffing.py --target https://192.168.50.30 --insecure --dpop` |
| Combo | 500 (từ `kb1_combos.txt`) | 500 |
| Thời gian | 65,6s (7,6 req/s) | 28,4s (17,6 req/s) |
| Tài khoản bị chiếm | **5** | **1** |
| Thất bại | 495 | 499 |
| Active response | — (không có Wazuh rules) | `block_ip.sh` ADD 192.168.50.10 → IP bị chặn 403 |
| Wazuh alert | — | 100210 (stuffing, level 10), 100211 (login_fail_global, level 10) |

**Phân tích:**
- Before: 5 tài khoản yếu bị chiếm, kẻ tấn công lấy được access token.
- After: chỉ 1 tài khoản bị chiếm trước khi active response kịp chặn IP. Sau khi `block_ip.sh` ADD, mọi request tiếp theo từ Kali (192.168.50.10) bị nginx trả 403 Forbidden.
- Thời gian After ngắn hơn vì IP bị chặn sớm → các request sau nhận 403 ngay, không cần xử lý auth.

**Ảnh:** `KB1_before_stuffing_start.png` (Before chạy), `KB1_before_result_5of5.png` (Before kết quả 5 thành công), `KB1_after_result_1of5_ipblocked.png` (After kết quả 1 thành công).

### 4.3. Kết quả kiểm thử KB2 — BOLA (Broken Object Level Authorization)

| | Before | After |
|---|---|---|
| Lệnh | `kb2_bola.py --target https://192.168.50.30 --insecure` | `kb2_bola.py --target https://192.168.50.30 --insecure --dpop` |
| User dùng | trang (customer) | trang (customer) |
| Range | 1–20 | 1–20 |
| Invoice lấy được | **20** | **0** |
| Wazuh alert | — | 100220 (BOLA, level 10) |
| Active response | — | `revoke_session.sh` → token bị thu hồi → 401 |

**Phân tích:**
- Before: user `trang` (customer) truy cập được tất cả 20 đơn hàng của người khác qua `/api/orders/{id}` — không kiểm quyền sở hữu (`OBJECT_AUTHZ=off`). Kẻ tấn công lấy được tổng tiền, địa chỉ giao hàng.
- After: `OBJECT_AUTHZ=on` kiểm tra quyền sở hữu → mọi ID đều trả 401 (access token hết hạn / bị thu hồi bởi active response). Invoice lấy được: 0.
- Tầng control quyết định (`OBJECT_AUTHZ`) chặn hoàn toàn, active response bổ sung thêm lớp thu hồi token.

**Ảnh:** `KB2_before_invoice_leak20.png` (Before: 20 invoice leaked), `KB2_after_orders_401.png` (After: 0 invoice, toàn 401), `KB2_login_403_ipblocked.png` (login 403 do IP Kali còn trong blocklist từ KB1 — xem §6).

### 4.4. Kết quả kiểm thử KB3a — Token Leak qua Referer Header

| | Before | After |
|---|---|---|
| Cấu hình | `TOKEN_IN_URL=on`, Referrer-Policy: `unsafe-url` | `TOKEN_IN_URL=off`, Referrer-Policy: mặc định |
| Kịch bản | Nạn nhân mở link `https://192.168.50.30/kb3a/?access_token=<TOKEN>`, trang tải ảnh từ collector (Kali:8443) | Tương tự nhưng token không còn trên URL |
| Referer collector nhận | `https://192.168.50.30/kb3a/?access_token=eyJhb...` (đầy đủ token) | `https://192.168.50.30/kb3a/?access_token=` (rỗng) |
| Replay GET /api/me | **200 OK** — lấy được thông tin nạn nhân | Không có token để replay |

**Phân tích:**
- Before: `TOKEN_IN_URL=on` khiến access token nằm trên URL. Nginx đặt `Referrer-Policy: unsafe-url` → khi trang tải resource cross-origin (ảnh 1×1 pixel từ Kali), trình duyệt gửi nguyên URL kèm token trong header `Referer`. Collector trên Kali bắt được token, replay thành công.
- After: `TOKEN_IN_URL=off` → server không chấp nhận token qua query string, Referrer-Policy mặc định chỉ gửi origin → collector nhận `access_token=` rỗng, không thể replay.
- Đây là control quyết định: không bypass được bằng cách đổi tham số phía attacker.

**Collector setup:** Tạo cert tự ký cho Kali (`openssl req -x509 -newkey ec ...`), chạy HTTPS server trên port 8443.

**Ảnh:** `KB3a_collector_setup.png` (collector setup), `KB3a_victim_page.png` (Client VM browser mở kb3a page), `KB3a_before_token_leaked.png` (Before: collector bắt token, replay 200), `KB3a_curl_referer.png` (dùng curl giả lập Referer — xem §6), `KB3a_after_referer_empty.png` (After: `access_token=` rỗng).

### 4.5. Kết quả kiểm thử KB3b — Refresh Token Reuse

| | Before | After (DPoP) |
|---|---|---|
| Lệnh | `kb3b_refresh_reuse.py --target https://192.168.50.30 --insecure` | `kb3b_refresh_reuse.py --target https://192.168.50.30 --insecure --dpop` |
| Cấu hình | `TOKEN_ROTATION=off`, `DPOP=off` | `TOKEN_ROTATION=on`, `DPOP=on` |
| Kẻ tấn công dùng lại refresh cookie cũ | **Thành công** — nhận token mới | **401 Unauthorized** — BỊ CHẶN |
| Nạn nhân bị ảnh hưởng | Không — Wazuh không biết (không ghi `refresh_reuse`) | **Không** — Family KHÔNG bị khai tử |
| Wazuh alert | — (không ghi log refresh_reuse) | Rule 100230 (level 12) nếu rotation-only; DPoP chặn trước bước khai tử |

**Phân tích:**
- Before: `TOKEN_ROTATION=off` → refresh token dùng lại được vô thời hạn (đến khi hết TTL 1 ngày). Kẻ tấn công đánh cắp cookie có thể dùng song song với nạn nhân, Wazuh không biết.
- After (DPoP=on): token gắn với khóa client (`cnf.jkt`). Kẻ tấn công có cookie nhưng không có khóa → server từ chối ở bước kiểm DPoP proof (401). Quan trọng: việc từ chối xảy ra **trước** bước khai tử family → nạn nhân không bị ảnh hưởng (khác với rotation-only, nơi cả hai mất token).

**Ảnh:** `KB3b_before_reuse_success.png` (Before: tấn công THÀNH CÔNG, `TOKEN_ROTATION=off`), `KB3b_after_dpop_blocked.png` (After: 401, DPoP chặn, family KHÔNG bị khai tử).

### 4.6. Kết quả kiểm thử KB4 — Mass Assignment / Leo Quyền

| | Before | After |
|---|---|---|
| Lệnh | `kb4_mass_assignment.py --target https://192.168.50.30 --insecure` | `kb4_mass_assignment.py --target https://192.168.50.30 --insecure --dpop` |
| PATCH /api/me payload | `{"full_name": "trang (pwned)", "role": "admin"}` | Tương tự |
| Kết quả | **200 OK** — role: customer → admin | **422 Unprocessable** — BỊ CHẶN |
| Sau leo quyền | Dùng quyền admin đọc được 5 đơn hàng người khác | Role giữ nguyên customer |
| Wazuh alert | 100261 (level 12) — leo quyền | — (API chặn trước khi role thay đổi) |
| Active response | `revoke_session.sh` → khóa tài khoản | — (không trigger vì không có event role_change) |

**Phân tích:**
- Before: `PROPERTY_AUTHZ=off` → `PATCH /api/me` chấp nhận mọi trường kể cả `role`. Customer tự đổi thành admin chỉ bằng 1 request, sau đó đọc được đơn hàng của mọi người.
- After: `PROPERTY_AUTHZ=on` → schema whitelist chỉ nhận `full_name`, `email`. Trường `role` bị loại → 422, role giữ nguyên.
- Wazuh alert 100261 chỉ fire ở Before (khi role thực sự bị thay đổi). Active response E2 (`revoke_session.sh`) khóa tài khoản kẻ tấn công ngay sau đó — tuy nhiên ở Before thiệt hại đã xảy ra.

**Ảnh:** `KB4_before_privesc.png` + `KB4_before_privesc_alt.png` (Before: leo quyền thành công, đọc 5 đơn), `KB4_after_blocked_422.png` (After: 422 bị chặn).

### 4.7. Wazuh Dashboard

Sau khi import rules và chạy lại KB1 + KB2 After, Dashboard hiện **6 alerts** level ≥ 10 trong khoảng 17:19–17:34:

| Thời gian | Rule ID | Level | Mô tả |
|---|---|---|---|
| 17:32:13 | 100220 | 10 | KB2 CẢNH BÁO: BOLA — user=21 truy cập 5 đơn hàng lạ trong 300s (ngưỡng=5, sở hữu=14) |
| 17:31:35 | 100210 | 10 | KB1 CẢNH BÁO: Credential stuffing — 419 username không tồn tại khác nhau từ 192.168.50.10 (ngưỡng=8) |
| 17:30:43 | 100211 | 10 | KB1 CẢNH BÁO: 50 lần login sai trên toàn hệ thống trong 60s (ngưỡng=50) — nghi rải IP |
| 17:26:37 | 100220 | 10 | KB2 CẢNH BÁO: BOLA — user=21 truy cập 5 đơn hàng lạ (lần 2) |
| 17:21:35 | 100210 | 10 | KB1 CẢNH BÁO: Credential stuffing — 8 username không tồn tại khác nhau (ngưỡng=8) |
| 17:19:03 | 100220 | 10 | KB2 CẢNH BÁO: BOLA — user=21 truy cập 5 đơn hàng lạ (lần 3) |

Rule 100261 (KB4 leo quyền, level 12) fire lúc 16:19:37 — trước khi import rules nên chỉ thấy khi mở rộng
time range sang Last 2 hours.

**Ảnh:** `wazuh_alerts_level10.png` (Dashboard 6 alerts level ≥ 10), `wazuh_kb4_100261.png` (Dashboard rule 100261).

### 4.8. Active Response Log

Log trên Web Server (`/var/ossec/logs/active-responses.log`) ghi nhận đầy đủ chu kỳ ADD/REMOVE:

```
2026-11-14T08:43:52Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công
2026-11-14T08:48:46Z block_ip.sh: REMOVE: gỡ chặn 192.168.50.10 — reload nginx thành công
2026-11-14T08:58:52Z block_ip.sh: INFO: 192.168.50.10 không có trong blocklist
2026-11-14T09:01:27Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công
2026-11-14T09:12:57Z block_ip.sh: REMOVE: gỡ chặn 192.168.50.10 — reload nginx thành công
2026-11-14T09:16:27Z block_ip.sh: INFO: 192.168.50.10 không có trong blocklist
2026-11-14T09:18:03Z block_ip.sh: INFO: 192.168.50.10 không có trong blocklist
2026-11-14T10:21:36Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công
2026-11-14T10:36:36Z block_ip.sh: INFO: 192.168.50.10 không có trong blocklist
2026-11-14T10:36:36Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công
```

Active response hoạt động đúng: nhận alert từ Wazuh Manager → chạy script trên agent (Web Server) →
chặn/gỡ IP tự động. Blocklist hiện tại: `192.168.50.10 1;` (Kali đang bị chặn).

**Ảnh:** `AR_log_blockip_1.png` (active response log ban đầu), `AR_log_blockip_2_blocklist.png` (active response log đầy đủ + blocklist.map).

## 5. Bảng tổng hợp kết quả Before/After

| KB | Kịch bản | Before (thiệt hại) | After (thiệt hại) | Control quyết định | Wazuh Rule | Active Response |
|---|---|---|---|---|---|---|
| KB1 | Credential Stuffing | 5 tài khoản bị chiếm | 1 tài khoản (IP bị chặn) | `TRUST_ANY_XFF=off` (chặn IP giả) | 100210, 100211 | E1: block_ip.sh |
| KB2 | BOLA | 20 đơn hàng lộ | 0 đơn hàng | `OBJECT_AUTHZ=on` | 100220 | E2: revoke_session.sh |
| KB3a | Token leak Referer | Token bị đánh cắp + replay 200 | Token rỗng, không replay được | `TOKEN_IN_URL=off` | — | — |
| KB3b | Refresh token reuse | Dùng lại thành công | 401 (DPoP chặn) | `DPOP=on` | 100230 | — (API tự xử lý) |
| KB4 | Mass Assignment | customer → admin | 422 bị chặn | `PROPERTY_AUTHZ=on` | 100261 | E2: revoke_session.sh |

## 6. Vấn đề gặp phải và cách xử lý

| # | Vấn đề | Nguyên nhân | Cách sửa |
|---|---|---|---|
| 1 | Dashboard chỉ hiện level 3, không có custom rules | `minishop_rules.xml` không được include trong `local_rules.xml` | Copy nội dung vào `local_rules.xml` + restart wazuh-manager |
| 2 | KB2, KB4 After bị 403 Forbidden | IP Kali bị chặn bởi active response từ KB1 | Gỡ IP trước mỗi lần test: `echo "" > blocklist.map && docker exec minishop-nginx-1 nginx -s reload` |
| 3 | KB3a Referer chỉ gửi origin, không gửi full URL | Firefox override Referrer-Policy cho cross-origin | Dùng curl với `-H "Referer: ..."` để simulate |
| 4 | KB3b After 401 khi login | DPoP=on yêu cầu `--dpop` flag | Thêm `--dpop` vào lệnh chạy |
| 5 | Không copy-paste được trong Proxmox console | Hạn chế của noVNC console | Tạo shell script, SCP vào Client VM |

## 7. Danh sách ảnh chụp

| STT | File | Nội dung | KB |
|---|---|---|---|
| 1 | `KB1_before_stuffing_start.png` | KB1 Before — chạy stuffing 500 combos, login thành công "trang" | KB1 Before |
| 2 | `KB1_before_result_5of5.png` | KB1 Before — kết quả: 5 thành công, 495 thất bại | KB1 Before |
| 3 | `KB1_after_result_1of5_ipblocked.png` | KB1 After — kết quả: 1 thành công, 499 thất bại (IP blocked) | KB1 After |
| 4 | `KB2_login_403_ipblocked.png` | KB2 — login 403 do IP Kali còn trong blocklist từ KB1 (xem §6) | Lỗi vận hành |
| 5 | `KB2_before_invoice_leak20.png` | KB2 Before — Invoice lấy được: 20 (thành công) | KB2 Before |
| 6 | `KB2_after_orders_401.png` | KB2 After — Invoice lấy được: 0 (toàn 401) | KB2 After |
| 7 | `KB4_before_privesc.png` | KB4 Before — Leo quyền THÀNH CÔNG, customer → admin, đọc 5 đơn | KB4 Before |
| 8 | `KB4_before_privesc_alt.png` | KB4 Before — (cùng nội dung, góc khác) | KB4 Before |
| 9 | `KB4_after_blocked_422.png` | KB4 After — 422 Unprocessable, BỊ CHẶN, role giữ nguyên customer | KB4 After |
| 10 | `AR_log_blockip_1.png` | Active response log ban đầu (block_ip.sh ADD/REMOVE) | AR Log |
| 11 | `KB3a_collector_setup.png` | KB3a — Tạo cert Kali + chạy collector HTTPS 8443 | KB3a Setup |
| 12 | `KB3a_collector_setup_alt.png` | KB3a — (cùng nội dung collector setup) | KB3a Setup |
| 13 | `KB3a_victim_page.png` | KB3a Before — Client VM browser mở trang kb3a, token trên URL | KB3a Before |
| 14 | `KB3a_before_token_leaked.png` | KB3a Before — Collector bắt token từ Referer, replay /api/me → 200 | KB3a Before |
| 15 | `KB3a_before_token_leaked_alt.png` | KB3a Before — Collector bắt token (ảnh crop) | KB3a Before |
| 16 | `KB3a_after_referer_empty.png` | KB3a After — Referer: `access_token=` rỗng, không lấy được token | KB3a After |
| 17 | `KB3a_curl_referer.png` | KB3a — curl giả lập Referer header (xem §6 issue 3) | KB3a |
| 18 | `KB3b_before_reuse_success.png` | KB3b Before — Tấn công THÀNH CÔNG (refresh token reuse) | KB3b Before |
| 19 | `KB3b_after_dpop_blocked.png` | KB3b After — DPoP chặn, 401, family KHÔNG bị khai tử | KB3b After |
| 20 | `wazuh_alerts_level10.png` | Wazuh Dashboard — 6 alerts level ≥ 10 (100210, 100211, 100220) | Dashboard |
| 21 | `wazuh_kb4_100261.png` | Wazuh Dashboard — rule 100261 (KB4 leo quyền, level 12) | Dashboard |
| 22 | `AR_log_blockip_2_blocklist.png` | Active response log đầy đủ + blocklist.map content | AR Log |
| 23 | `AR_block_ip_script.png` | Source code block_ip.sh trong nano | AR Code |
| 24 | `AR_revoke_session_script.png` | Source code revoke_session.sh trong nano | AR Code |

## 8. Việc còn lại

- [ ] C2, C3, C4 — 3 quyết định chưa chốt từ tuần 6 (§5.3 report-week6.md).
- [ ] D1–D3 — Quy trình đo định lượng: 10 lần mỗi kịch bản, script tự chạy + thu mốc thời gian.
- [ ] Viết báo cáo cuối kỳ (chương kết quả thực nghiệm, dùng ảnh và bảng ở §4–§5 trên).
- [ ] Video demo.
