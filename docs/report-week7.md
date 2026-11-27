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

- [x] E1. Script `block_ip.sh`: rule 100210 (stuffing) / 100241 (hammering) → ghi IP vào `blocklist.map` + `nginx -s reload`, hẹn giờ tự gỡ sau 15 phút (tự gỡ đúng 900 s đã quan sát 2026-11-27, xem T1, §4.8).
- [x] E2. Script `revoke_session.sh`: rule 100220 (BOLA) / 100261 (leo quyền) → gọi `/internal/revoke` (thu hồi token) và `/internal/lock` (khóa tài khoản).
- [x] E3. Cấu hình `ossec.conf` active response gắn `<rules_id>` (100210, 100241 cho E1; 100220, 100261 cho E2).
- [x] E4. Import `minishop_rules.xml` vào `local_rules.xml` trên Wazuh Server (rules 100100–100261).
- [x] E5. Push code `block_ip.sh` và `revoke_session.sh` lên GitHub.

### F. Kiểm thử KB1–KB4 trên lab (ảnh cho báo cáo)

- [x] F1. KB1 Before + After trên lab (credential stuffing).
- [x] F2. KB2 Before + After trên lab (BOLA).
- [x] F3. KB3a Before + After trên lab (token leak qua Referer). **Làm lại bằng trình duyệt thật 2026-11-15**
  (Chrome qua SSH SOCKS tunnel): Before rò token + replay 200, After Referer chỉ còn origin (§4.4).
- [x] F4. KB3b Before + After trên lab (refresh token reuse).
- [x] F5. KB4 Before + After trên lab (mass assignment / leo quyền).
- [x] F6. Wazuh Dashboard screenshot (rule level ≥ 10).
- [x] F7. Active response log screenshot.
- [x] F8. Source code active response screenshot.

## 3. Tiêu chí hoàn thành tuần 7

- [x] **T1.** Active response E1 (block IP) chạy đầu-cuối: KB1 After → Wazuh alert 100210 → `block_ip.sh` ADD → IP bị chặn (403) → **tự gỡ sau đúng 900 s** → 200. ADD + chặn 403 đạt từ lượt 2026-11-15 (§4.2); **phần tự gỡ đạt 2026-11-27** (lượt để nguyên 15 phút, không gỡ tay): `ADD` 12:57:46Z, `REMOVE` 13:12:46Z (§4.8).
- [x] **T2.** Active response E2 (revoke/lock) chạy đầu-cuối: KB2 After → Wazuh alert 100220 → `revoke_session.sh` → token bị thu hồi (401).
  Đạt **2026-11-15 00:13** (giờ lab), sau khi sửa hai lỗi script (§6 mục 6, 7) — không phải ngày 2026-11-14 như bản
  đầu của báo cáo này ghi: lúc đó `revoke_session.sh` bị cắt cụt và chưa chạy lần nào.
- [x] **T3.** Wazuh Dashboard hiện đủ các custom rule: 100210, 100211, 100220, 100261 ở level ≥ 10.
- [x] **T4.** Có ảnh chụp đầy đủ cả Before/After cho 4 kịch bản + Dashboard + active response log. KB3a bằng trình
  duyệt thật bổ sung 2026-11-15 (F3).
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

> **Đính chính (2026-11-27, §6 mục 9):** mô tả "rules chưa được include" ở trên **không đúng**. `minishop_rules.xml`
> đã nằm trong `/var/ossec/etc/rules/` từ 2026-11-10 và Wazuh tự nạp mọi file trong thư mục đó, nên luật chạy từ
> trước (khớp log: `ADD` lúc 15:43, 100261 lúc 16:19). Lệnh `cp` lúc 2026-11-14 10:16:19Z chỉ tạo bản trùng trong
> `local_rules.xml`. Việc Dashboard "chỉ thấy level 3" nhiều khả năng do bộ lọc/khoảng thời gian, không phải do luật.

**Script đã deploy:**

| Script | Vị trí trên Web Server | Chức năng | Trigger rules |
|---|---|---|---|
| `block_ip.sh` (140 dòng) | `~/DoAnCN/deploy/wazuh/block_ip.sh` | Ghi IP vào `blocklist.map`, `nginx -s reload` trong container `minishop-nginx-1`, tự gỡ sau 900s (15 phút) | 100210 (stuffing), 100241 (hammering) |
| `revoke_session.sh` (118 dòng) | `~/DoAnCN/deploy/wazuh/revoke_session.sh` | Gọi API internal `127.0.0.1:8081` với `X-Internal-Key`: 100220 → `/internal/revoke` (thu hồi token theo `user_id`); 100261 → `/internal/lock` (khóa tài khoản theo `target_user_id`, kèm thu hồi token) | 100220 (BOLA), 100261 (leo quyền) |

Wazuh gọi **bản sao** trong `/var/ossec/active-response/bin/` (không phải symlink): sau mỗi lần `git pull` phải
`sudo cp` lại rồi `chown root:wazuh`, `chmod 750`. `backend/tests/test_wazuh_ar_scripts.py` chạy `bash -n` trên cả
hai script.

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

- Lượt lặp lại 2026-11-15 (`KB1_after_ar_fixed_kali_*.png`): request 1–10 trả 401/200, **từ request 16 trở đi
  toàn 403** — lệnh chặn có hiệu lực trong vòng 6 request (khoảng 0,3 s) sau cảnh báo ở request thứ 10 (ngưỡng 8
  username không tồn tại). Vẫn mất 1 tài khoản (`trang`, request 6) vì nó nằm trước ngưỡng; 28,6 s.

**Ảnh:** `KB1_before_stuffing_start.png` (Before chạy), `KB1_before_result_5of5.png` (Before kết quả 5 thành công), `KB1_after_result_1of5_ipblocked.png` (After kết quả 1 thành công), `KB1_after_ar_fixed_kali_1_403.png` + `_2_result.png` (lượt lặp lại, thấy rõ điểm chuyển sang 403).

### 4.3. Kết quả kiểm thử KB2 — BOLA (Broken Object Level Authorization)

| | Before | After |
|---|---|---|
| Lệnh | `kb2_bola.py --target https://192.168.50.30 --insecure` | `kb2_bola.py --target https://192.168.50.30 --insecure --dpop` |
| User dùng | trang (customer) | trang (customer) |
| Range | 1–20 | 1–20 |
| Đơn hàng đọc được qua `/api/orders/{id}` | 20/20 | **1/20** (chỉ đơn 20 của chính `trang`); 19 đơn lạ trả **404** |
| Invoice lấy được qua `/api/orders/{id}/invoice` | **20** | **20** — endpoint này **cố ý không kiểm quyền ở cả hai trạng thái** (biến thể KB2, CLAUDE.md §5) |
| Wazuh alert | — | 100220 (BOLA, level 10) |
| Active response | — | `revoke_session.sh` → `REVOKE` user=21 cùng giây với sự kiện → request kế tiếp trả 401 |

**Phân tích (số liệu lượt chạy 2026-11-14 23:59 và 2026-11-15 00:13, giờ lab):**
- Before: user `trang` (customer) truy cập được tất cả 20 đơn hàng của người khác qua `/api/orders/{id}` — không kiểm quyền sở hữu (`OBJECT_AUTHZ=off`). Kẻ tấn công lấy được tổng tiền, địa chỉ giao hàng.
- After: `OBJECT_AUTHZ=on` → đơn của người khác trả **404**, chỉ đơn của chính mình trả 200. Đây là control quyết định; nó chặn ngay từ request đầu, không cần chờ phát hiện.
- Sau 5 đơn lạ, module phát `bola_suspect` (17:13:55.449Z) → Wazuh 100220 → `revoke_session.sh` ghi `REVOKE` lúc 17:13:55Z. Trên Kali thấy 401 + đăng nhập lại ngay sau ID 6. Có thêm một lần 401 ở ID 8: mốc thu hồi tính theo giây, token cấp trong cùng giây với mốc cũng bị coi là cũ.
- Thu hồi token **không chặn** kẻ tấn công đăng nhập lại (script tự đăng nhập lại và quét tiếp); nó chỉ vô hiệu token đang có. Thứ giữ thiệt hại ở 0 là `OBJECT_AUTHZ`.
- **`/invoice` vẫn lộ 20/20 ở After**: đúng thiết kế (minh họa "quên một endpoint"), không phải lỗi của lượt chạy.
- Ảnh `y_KB2_after_orders_401.png` (2026-11-14 16:17, mọi ID trả 401) **không** phải bằng chứng của `OBJECT_AUTHZ` và chưa giải thích được nguyên nhân; bảng trên không dùng nó. Bản đầu của báo cáo ghi "Invoice 20 → 0" dựa trên ảnh này là sai.

**Ảnh:** `KB2_before_invoice_leak20.png` (Before: 20 invoice), `KB2_after_ar_kali_1_orders_404.png` + `KB2_after_ar_kali_2_invoice_20.png` (After: 19 × 404, invoice vẫn 20), `KB2_after_ar_fixed_kali.png` + `KB2_after_ar_fixed_server.png` (After: 401 giữa lượt quét, `bola_suspect` và `REVOKE` cùng giây), `KB2_after_ar_wazuh_100220.png`, `KB2_login_403_ipblocked.png` (login 403 do IP Kali còn trong blocklist từ KB1 — xem §6), `y_KB2_after_orders_401.png` (không dùng, xem trên).

### 4.4. Kết quả kiểm thử KB3a — Token Leak qua Referer Header

| | Before | After |
|---|---|---|
| Cấu hình | `TOKEN_IN_URL=on`, Referrer-Policy: `unsafe-url` | `TOKEN_IN_URL=off`, Referrer-Policy: mặc định |
| Kịch bản | Nạn nhân mở link `https://192.168.50.30/kb3a/?access_token=<TOKEN>`, trang tải ảnh từ collector (Kali:8443) | Tương tự nhưng token không còn trên URL |
| Referer collector nhận | `https://192.168.50.30/kb3a/?access_token=eyJhbGci...` (đầy đủ token) | `https://192.168.50.30/` (chỉ origin, không token) |
| Replay GET /api/me | **200 OK** — `{"id":21,"username":"trang",...}` | Không có token để replay |

**Làm lại bằng trình duyệt thật 2026-11-15** (số liệu ở đây là của lượt này, thay cho lượt curl giả lập ngày
2026-11-14 — xem ghi chú cuối mục). Truy cập qua **SSH SOCKS tunnel** (`ssh ... -D 1080`) với Chrome trên máy dev
trỏ SOCKS `127.0.0.1:1080`, nên nguồn mà collector thấy là **`192.168.50.30`** (điểm thoát của tunnel = Web
Server), không phải Client `.20`. Điều đó không ảnh hưởng kết luận: thứ cần chứng minh là một **trình duyệt thật tự
đính kèm Referer**, còn IP nguồn chỉ là nơi tunnel thoát ra.

**Phân tích:**
- Before (`curl -skI .../kb3a/` trả `referrer-policy: unsafe-url`): mở trang nạn nhân `/kb3a/?access_token=<TOKEN>`, trang tự tải ảnh 1×1 cross-origin từ collector. Trình duyệt gửi **nguyên URL kèm `access_token=`** trong header `Referer`. Collector tách token, replay `GET /api/me` → **200**, đọc được hồ sơ `trang`.
- After (`curl -skI` không còn `unsafe-url`): tải lại đúng trang đó, collector nhận ba request ảnh nhưng Referer chỉ còn `https://192.168.50.30/` — **không có token**, không có dòng replay. Ngoài ra app After còn từ chối `?access_token=` qua query string.
- Đây là control quyết định: không bypass được bằng cách đổi tham số phía attacker.

**Collector setup:** cert tự ký cho Kali có SAN IP (`openssl req -x509 -newkey ec ... -addext "subjectAltName=IP:192.168.50.10"`), chạy HTTPS trên 8443. Chrome cần cert có SAN mới cho qua.

**Ảnh (lượt trình duyệt thật 2026-11-15):** `KB3a_before_nginx_header.png` (`referrer-policy: unsafe-url`), `KB3a_before_browser_victim.png` (trang nạn nhân, token trên URL), `KB3a_before_browser_collector.png` (collector bắt token + replay `GET /api/me -> 200`), `KB3a_after_browser_collector.png` (Referer chỉ còn origin, không replay), `KB3a_collector_direct_test.png` (mở thẳng `p.png` để nhận cert — Referer trống, không phải bằng chứng rò rỉ).

> Các ảnh ngày 2026-11-14 (`KB3a_before_token_leaked*.png`, `y_KB3a_curl_referer.png`, `y_KB3a_after_referer_empty.png`, `y_KB3a_victim_page.png`, `KB3a_collector_setup*.png`) là lượt **giả lập bằng curl từ chính Kali** — không chứng minh được tác dụng của cờ server, đã được thay bằng lượt trình duyệt thật ở trên, nên **không dùng** trong báo cáo cuối.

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
| Active response | `revoke_session.sh` → `LOCK` user=21 cùng giây với cảnh báo; lần đăng nhập sau trả 401 | — (không trigger vì không có event role_change) |

Bằng chứng active response lấy ở lượt 2026-11-15 00:04 (giờ lab), trạng thái **After nhưng tắt riêng
`PROPERTY_AUTHZ`** (chạy kèm `--dpop`): cảnh báo 100261 lúc 17:04:23.6Z, dòng `LOCK` lúc 17:04:23Z, TTL khóa còn 836 s
khi kiểm. Chuỗi demo vẫn đọc đủ 5 đơn trước khi khóa tới.

**Phân tích:**
- Before: `PROPERTY_AUTHZ=off` → `PATCH /api/me` chấp nhận mọi trường kể cả `role`. Customer tự đổi thành admin chỉ bằng 1 request, sau đó đọc được đơn hàng của mọi người.
- After: `PROPERTY_AUTHZ=on` → schema whitelist chỉ nhận `full_name`, `email`. Trường `role` bị loại → 422, role giữ nguyên.
- Wazuh alert 100261 chỉ fire ở Before (khi role thực sự bị thay đổi). Active response E2 (`revoke_session.sh`) khóa tài khoản kẻ tấn công ngay sau đó — tuy nhiên ở Before thiệt hại đã xảy ra.
- **Giới hạn của phản ứng:** khóa có thời hạn (`LOCK_DEFAULT_S=900`) và **không trả lại role** — sau 15 phút tài khoản đăng nhập lại được với quyền admin. Muốn sạch phải hạ role bằng tay (hoặc `seed --reset` trên lab).

**Ảnh:** `KB4_before_privesc.png` + `KB4_before_privesc_alt.png` (Before: leo quyền thành công, đọc 5 đơn), `KB4_after_blocked_422.png` (After: 422 bị chặn), `KB4_noctrl_ar_kali_1_privesc.png` + `KB4_noctrl_ar_kali_2_locked.png` (leo quyền rồi bị khóa), `KB4_noctrl_ar_wazuh_100261.png`, `AR_log_revoke_and_lock.png` (dòng `REVOKE` và `LOCK` + TTL).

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

**Đọc lại log này (kiểm 2026-11-15):**

- Trong log ngày 2026-11-14 **không có dòng `revoke_session.sh` nào**, dù 100220 nổ 3 lần và 100261 nổ 1 lần:
  script bị cắt cụt nên bash từ chối chạy (§6 mục 6).
- **Trong log 2026-11-14 chưa có lượt tự gỡ chặn nào ở đúng 900 s.** Hai dòng `REMOVE` (08:48:46Z, 09:12:57Z) đến
  sau 294 s và 690 s kể từ `ADD`, tức do gỡ tay; đến đúng 900 s thì bộ hẹn giờ chỉ ghi "không có trong blocklist".
  Bằng chứng tự gỡ có ở lượt 2026-11-27 bên dưới.
- Dòng `ADD` lúc 10:36:36Z là phản ứng cho cảnh báo 100210 lúc 10:31:35Z, **bị kẹt 5 phút** sau bộ hẹn giờ của
  lượt `ADD` 10:21:36Z (§6 mục 7).

Log sau khi sửa hai script (2026-11-14T16:54Z trở đi, tức 23:54 giờ lab):

```
2026-11-14T16:47:25Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công
2026-11-14T16:54:45Z revoke_session.sh: REVOKE: rule 100220 (bola_suspect) — thu hồi token user=999999 thành công   (thử tay)
2026-11-14T16:56:36Z block_ip.sh: REMOVE: gỡ chặn 192.168.50.10 — reload nginx thành công                           (gỡ tay)
2026-11-14T17:02:25Z block_ip.sh: INFO: 192.168.50.10 không có trong blocklist                                      (hẹn giờ 900 s)
2026-11-14T17:02:25Z revoke_session.sh: REVOKE: rule 100220 (bola_suspect) — thu hồi token user=21 thành công       (trễ 188 s, §6 mục 7)
2026-11-14T17:04:23Z revoke_session.sh: LOCK: rule 100261 (role_change) — khóa tài khoản user=21 thành công
2026-11-14T17:11:51Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công                                 (bản đã sửa)
2026-11-14T17:13:35Z block_ip.sh: REMOVE: gỡ chặn 192.168.50.10 — reload nginx thành công                           (gỡ tay)
2026-11-14T17:13:55Z revoke_session.sh: REVOKE: rule 100220 (bola_suspect) — thu hồi token user=21 thành công       (cùng giây với sự kiện)
```

**Lượt tự gỡ chặn 2026-11-27 (T1).** Trạng thái After, trước khi chạy đã dọn `blocklist.map`, `/tmp/minishop-block/`
và kiểm không còn tiến trình `sleep 900` cũ. Kali chạy `kb1_stuffing.py --target https://192.168.50.30 --insecure
--dpop`, sau đó **để nguyên 15 phút, không gỡ tay, không chạy kịch bản khác**:

```
2026-11-27T12:57:46Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công
2026-11-27T13:12:46Z block_ip.sh: REMOVE: gỡ chặn 192.168.50.10 — reload nginx thành công
```

| Mốc (UTC) | Sự kiện |
|---|---|
| 12:57:46 | Wazuh cảnh báo 100210 (level 10, "8 username không tồn tại khác nhau") — Dashboard 19:57:46 giờ VN |
| 12:57:46 | `block_ip.sh` `ADD` 192.168.50.10 (cùng giây với cảnh báo) |
| — | Lượt KB1 kết thúc: 1 thành công / 499 thất bại, 29,1 s; `curl /health` từ Kali → **403** |
| 13:12:46 | `block_ip.sh` `REMOVE` — **đúng 900 s** sau `ADD`, do bộ hẹn giờ; `curl /health` từ Kali → **200** |

Giới hạn còn lại: nếu IP bị bắt lại khi đang bị chặn, script ghi "gia hạn" nhưng bộ hẹn giờ của lần chặn đầu vẫn gỡ
ở mốc 900 s cũ — thời gian chặn không được kéo dài.

**Ảnh lượt T1:** `T1_KB1_after_ar_1_log_add.png`, `T1_KB1_after_ar_2_kali_result_403.png`,
`T1_KB1_after_ar_3_kali_403_to_200.png`, `T1_KB1_after_ar_4_log_add_remove_900s.png`,
`T1_KB1_after_ar_5_wazuh_100210.png`.

**Ảnh:** `AR_log_blockip_1.png` (active response log ban đầu), `AR_log_blockip_2_blocklist.png` (active response log đầy đủ + blocklist.map), `AR_log_revoke_and_lock.png`, `KB2_after_ar_fixed_server.png`.

## 5. Bảng tổng hợp kết quả Before/After

| KB | Kịch bản | Before (thiệt hại) | After (thiệt hại) | Control quyết định | Wazuh Rule | Active Response |
|---|---|---|---|---|---|---|
| KB1 | Credential Stuffing | 5 tài khoản bị chiếm | 1 tài khoản (IP bị chặn) | `TRUST_ANY_XFF=off` (chặn IP giả) | 100210, 100211 | E1: block_ip.sh |
| KB2 | BOLA | 20 đơn hàng lộ | 0 đơn lạ qua `/api/orders/{id}` (19 × 404); `/invoice` vẫn lộ 20 (cố ý) | `OBJECT_AUTHZ=on` | 100220 | E2: revoke_session.sh (thu hồi token) |
| KB3a | Token leak Referer | Token lộ qua Referer, replay `/api/me` 200 | Referer chỉ còn origin, không replay được | `TOKEN_IN_URL=off` (+ Referrer-Policy) | — | — |
| KB3b | Refresh token reuse | Dùng lại thành công | 401 (DPoP chặn) | `DPOP=on` | 100230 | — (API tự xử lý) |
| KB4 | Mass Assignment | customer → admin | 422 bị chặn | `PROPERTY_AUTHZ=on` | 100261 | E2: revoke_session.sh (khóa 15 phút, không trả lại role) |

KB1 không có control quyết định: `TRUST_ANY_XFF=off` chỉ vô hiệu việc **giả** IP; với một IP thật, thứ dừng được
cuộc tấn công là phát hiện + chặn IP, và nó vẫn mất các tài khoản nằm trước ngưỡng (`report-week6.md` §4.5, §4.7).

## 6. Vấn đề gặp phải và cách xử lý

| # | Vấn đề | Nguyên nhân | Cách sửa |
|---|---|---|---|
| 1 | Dashboard chỉ hiện level 3, không có custom rules | `minishop_rules.xml` không được include trong `local_rules.xml` | Copy nội dung vào `local_rules.xml` + restart wazuh-manager |
| 2 | KB2, KB4 After bị 403 Forbidden | IP Kali bị chặn bởi active response từ KB1 | Gỡ IP trước mỗi lần test: `echo "" > blocklist.map && docker exec minishop-nginx-1 nginx -s reload` |
| 3 | Lượt KB3a 2026-11-14 là giả lập bằng curl từ chính Kali, không chứng minh được cờ server | Dùng curl thay trình duyệt nên Referer do người gõ, không do cấu hình | **Đã sửa 2026-11-15:** chạy bằng Chrome thật qua SSH SOCKS tunnel (`-D 1080`); Before rò token + replay 200, After Referer chỉ origin (§4.4). Trình duyệt máy dev vào lab mà không cần giao diện VM |
| 4 | KB3b After 401 khi login | DPoP=on yêu cầu `--dpop` flag | Thêm `--dpop` vào lệnh chạy |
| 5 | Không copy-paste được trong Proxmox console | Hạn chế của noVNC console | Tạo shell script, SCP vào Client VM |
| 6 | E2 không chạy lần nào ngày 2026-11-14 (log không có dòng `revoke_session.sh`) | `revoke_session.sh` trong repo và trên lab bị **cắt cụt ở dòng 75**, giữa một chuỗi → `bash -n` báo lỗi, script không chạy. Bản cũ còn `eval` chuỗi dựng từ alert | Viết lại đủ 2 nhánh (100220 → revoke, 100261 → lock), bỏ `eval`, chỉ nhận chữ số; thêm test `bash -n` (2026-11-15) |
| 7 | Sau một lần chặn IP, active response kế tiếp bị trễ tới 15 phút (đo được: 188 s và 5 phút) | Tiến trình nền `sleep 900` trong `block_ip.sh` giữ stdin/stdout/stderr thừa kế từ `wazuh-execd`; execd chờ các ống này đóng. Cơ chế tái hiện được trên máy dev; trên lab mới xác nhận gián tiếp qua mốc thời gian | Cho tiến trình hẹn giờ đóng ba ống (`</dev/null >/dev/null 2>&1`). Kiểm lại 2026-11-15: `REVOKE` cùng giây với `bola_suspect` dù bộ hẹn giờ của lượt chặn trước còn chạy |
| 8 | 5 ảnh KB3a/KB3b đặt nhầm tên so với nội dung | Đổi tên hàng loạt từ tên theo giờ chụp | Đã đổi lại theo nội dung (2026-11-15) |
| 9 | Mốc "import rules" ở §4.1 và §4.7 mâu thuẫn với log: `block_ip.sh` đã `ADD` từ 15:43 và 100261 nổ lúc 16:19, tức luật đã được nạp trước đó | **Đã rõ (2026-11-27, ảnh `wazuh_rules_dir_mtime.png`):** `minishop_rules.xml` nằm trong `/var/ossec/etc/rules/` từ 2026-11-10 14:58Z, và Wazuh mặc định nạp mọi file trong thư mục này (`<rule_dir>etc/rules</rule_dir>`) — nên luật đã chạy từ trước. Lệnh `cp` sang `local_rules.xml` lúc 2026-11-14 10:16:19Z (17:16 giờ lab) không phải bước "bật luật" mà tạo **bản trùng** (cùng 14235 byte, cùng rule ID) | Sửa mô tả §4.1; kiểm `ossec.log` có cảnh báo trùng rule ID không, **Đã dọn 2026-11-27:** `wazuh-analysisd -t` báo `Rule ID ... is duplicated` cho mọi rule 1001xx–1002xx → trả `local_rules.xml` về bản `.bak-before-merge` (lưu bản trùng thành `.bak-dup-2026-11-27`), restart manager |

## 7. Danh sách ảnh chụp

| STT | File | Nội dung | KB |
|---|---|---|---|
| 1 | `KB1_before_stuffing_start.png` | KB1 Before — chạy stuffing 500 combos, login thành công "trang" | KB1 Before |
| 2 | `KB1_before_result_5of5.png` | KB1 Before — kết quả: 5 thành công, 495 thất bại | KB1 Before |
| 3 | `KB1_after_result_1of5_ipblocked.png` | KB1 After — kết quả: 1 thành công, 499 thất bại (IP blocked) | KB1 After |
| 4 | `KB2_login_403_ipblocked.png` | KB2 — login 403 do IP Kali còn trong blocklist từ KB1 (xem §6) | Lỗi vận hành |
| 5 | `KB2_before_invoice_leak20.png` | KB2 Before — Invoice lấy được: 20 (thành công) | KB2 Before |
| 6 | `y_KB2_after_orders_401.png` | KB2 After — Invoice lấy được: 0 (toàn 401) | KB2 After |
| 7 | `KB4_before_privesc.png` | KB4 Before — Leo quyền THÀNH CÔNG, customer → admin, đọc 5 đơn | KB4 Before |
| 8 | `KB4_before_privesc_alt.png` | KB4 Before — (cùng nội dung, góc khác) | KB4 Before |
| 9 | `KB4_after_blocked_422.png` | KB4 After — 422 Unprocessable, BỊ CHẶN, role giữ nguyên customer | KB4 After |
| 10 | `AR_log_blockip_1.png` | Active response log ban đầu (block_ip.sh ADD/REMOVE) | AR Log |
| 11 | `y_KB3a_collector_setup.png` | KB3a — Tạo cert Kali + chạy collector HTTPS 8443 | KB3a Setup |
| 12 | `y_KB3a_collector_setup_alt.png` | KB3a — (cùng nội dung collector setup) | KB3a Setup |
| 13 | `y_KB3a_victim_page.png` | KB3a Before — Client VM browser mở trang kb3a, token trên URL | KB3a Before |
| 14 | `y_KB3a_before_token_leaked.png` | KB3a Before — Collector bắt token từ Referer, replay /api/me → 200 | KB3a Before |
| 15 | `y_KB3a_before_token_leaked_alt.png` | KB3a Before — Collector bắt token (ảnh crop) | KB3a Before |
| 16 | `y_KB3a_after_referer_empty.png` | KB3a After — Referer: `access_token=` rỗng, không lấy được token | KB3a After |
| 17 | `y_KB3a_curl_referer.png` | KB3a — curl giả lập Referer header (xem §6 issue 3) | KB3a |
| 18 | `KB3b_before_reuse_success.png` | KB3b Before — Tấn công THÀNH CÔNG (refresh token reuse) | KB3b Before |
| 19 | `KB3b_after_dpop_blocked.png` | KB3b After — DPoP chặn, 401, family KHÔNG bị khai tử | KB3b After |
| 20 | `wazuh_alerts_level10.png` | Wazuh Dashboard — 6 alerts level ≥ 10 (100210, 100211, 100220) | Dashboard |
| 21 | `wazuh_kb4_100261.png` | Wazuh Dashboard — rule 100261 (KB4 leo quyền, level 12) | Dashboard |
| 22 | `AR_log_blockip_2_blocklist.png` | Active response log đầy đủ + blocklist.map content | AR Log |
| 23 | `y_AR_block_ip_script.png` | (không dùng) Source code block_ip.sh trong nano — bản trước khi sửa §6 mục 7; thay bằng ảnh 42–45 | AR Code |
| 24 | `y_AR_revoke_session_script.png` | Source code revoke_session.sh trong nano — **bản cắt cụt 75 dòng** (không dùng); thay bằng ảnh 46–48 | AR Code |
| 25 | `KB2_after_ar_kali_1_orders_404.png` | KB2 After — 19 đơn lạ trả 404, 1 đơn của mình 200 | KB2 After |
| 26 | `KB2_after_ar_kali_2_invoice_20.png` | KB2 After — `/invoice` vẫn lấy được 20 (cố ý) | KB2 After |
| 27 | `KB2_after_ar_server_bola_event.png` | KB2 After — dòng `bola_suspect`; lúc chụp `REVOKE` chưa tới (lỗi §6 mục 7) | KB2 After |
| 28 | `KB2_after_ar_wazuh_100220.png` | Wazuh — cảnh báo 100220 lúc 23:59:19 | Dashboard |
| 29 | `KB4_noctrl_ar_kali_1_privesc.png` | KB4 (tắt riêng `PROPERTY_AUTHZ`) — leo quyền, đọc 5 đơn | KB4 |
| 30 | `KB4_noctrl_ar_kali_2_locked.png` | KB4 — chạy lại: đăng nhập 401 do tài khoản bị khóa | KB4 |
| 31 | `KB4_noctrl_ar_wazuh_100261.png` | Wazuh — cảnh báo 100261 lúc 00:04:23 | Dashboard |
| 32 | `AR_log_revoke_and_lock.png` | Log: `REVOKE` user=21, `LOCK` user=21, TTL khóa 836 s | AR Log |
| 33 | `KB1_after_ar_fixed_kali_1_403.png` | KB1 After (lặp lại) — 403 từ request 16 | KB1 After |
| 34 | `KB1_after_ar_fixed_kali_2_result.png` | KB1 After (lặp lại) — 1 thành công, 499 thất bại, 28,6 s | KB1 After |
| 35 | `KB2_after_ar_fixed_kali.png` | KB2 After sau khi sửa `block_ip.sh` — 401 + đăng nhập lại giữa lượt quét | KB2 After |
| 36 | `KB2_after_ar_fixed_server.png` | Log: `bola_suspect` 17:13:55.449Z và `REVOKE` 17:13:55Z | AR Log |
| 37 | `T1_KB1_after_ar_1_log_add.png` | Log: `ADD` 192.168.50.10 lúc 12:57:46Z (2026-11-27) | T1 |
| 38 | `T1_KB1_after_ar_2_kali_result_403.png` | KB1 After — 1 thành công, 499 thất bại, 29,1 s; `/health` → 403 | T1 |
| 39 | `T1_KB1_after_ar_3_kali_403_to_200.png` | Kali: `/health` 403 khi bị chặn → 200 sau khi tự gỡ | T1 |
| 40 | `T1_KB1_after_ar_4_log_add_remove_900s.png` | Log: `ADD` 12:57:46Z và `REMOVE` 13:12:46Z — đúng 900 s | T1 |
| 41 | `T1_KB1_after_ar_5_wazuh_100210.png` | Wazuh — cảnh báo 100210 lúc 19:57:46 (giờ VN) | Dashboard |
| 42–45 | `AR_block_ip_script_v2_1.png` … `_4.png` | `cat -n` `block_ip.sh` bản đã sửa (140 dòng), chụp 2026-11-27 | AR Code |
| 46–48 | `AR_revoke_session_script_v2_1.png` … `_3.png` | `cat -n` `revoke_session.sh` bản đầy đủ (118 dòng), chụp 2026-11-27 | AR Code |
| 49 | `wazuh_rules_dir_mtime.png` | `/var/ossec/etc/rules/`: `minishop_rules.xml` từ 2026-11-10, `local_rules.xml` ghi đè 2026-11-14 10:16:19Z (§6 mục 9) | Wazuh |

Ghi chú: ảnh số 6 (`y_KB2_after_orders_401.png`) không dùng làm bằng chứng (§4.3); ảnh 14–17 của KB3a là giả lập
bằng curl (§4.4).

## 8. Việc còn lại

- [ ] **KB3a làm lại bằng trình duyệt thật** trên Client (`192.168.50.20`), mỗi trạng thái đều
  `up -d --force-recreate nginx api`; collector phải ghi request từ `.20` (F3, T4).
- [x] Một lượt chặn IP **để nguyên cho tự gỡ** → có dòng `REMOVE` ở đúng 900 s. **Xong 2026-11-27** (§4.8, ảnh 37–41).
- [x] Chụp lại ảnh source hai script theo bản đã sửa (2026-11-27, ảnh 42–48).
- [x] Trình tự "import rules" (§6 mục 9) — đã làm rõ bằng mốc file 2026-11-27. Còn: Thiện xác nhận nguyên nhân ảnh `y_KB2_after_orders_401.png`.
- [x] C2, C3, C4 — đã chốt 2026-11-27 (§9). Mục C2 *riêng của tuần 6* (cảnh báo cho lần thử bị chặn ở After) vẫn mở.
- [x] D1–D3 — đã chạy 10 lượt/ô Before+After trên lab (§11, `attacks/measure.py`); còn p95 là tuần 8–9.
- [ ] Viết báo cáo cuối kỳ (chương kết quả thực nghiệm, dùng ảnh và bảng ở §4–§5 trên).
- [x] KB3a: đổi sang **quảng cáo pop-up** (GVHD G3c), đã bake lại image Nginx + chụp ảnh thật (§11).
- [ ] Video demo.

## 9. Chốt ba quyết định mở C2/C3/C4 (2026-11-27, Thiện)

> **Lưu ý đánh số:** danh sách việc tuần 7 (file `huong-dan-claude-code.md`) đánh lại số khác với `report-week6.md`.
> Ánh xạ: **C2 (tuần 7)** = spraying = **C3 (week6 §2, §5.3)**; **C4 (tuần 7)** = 100202 sau NAT = **C4 (week6 §2)**;
> **C3 (tuần 7)** = KB3a không có tín hiệu hành vi = ý **G3(b)** trong góp ý GVHD (week6 §6), không nằm trong danh sách
> "C" của tuần 6. Mục C2 *riêng của tuần 6* (không có cảnh báo mức cao cho lần thử **bị chặn** ở After) vẫn mở — xem
> cuối mục. Dưới đây ghi theo nội dung, không theo số, để hai bên không lẫn.

### C2 (tuần 7) — Password spraying trên username thật chỉ nổ 100202 (level 8)

**Hiện trạng:** danh sách toàn username có thật × mật khẩu sai không sinh `unknown_user` nên **không** nổ
`stuffing_suspect` (từ 2026-11-10 tín hiệu này chỉ đếm `unknown_user` — `docs/behavior-module.md` §3), và nếu dưới
50 lần/60 s thì cũng không nổ `login_fail_global`. Chỉ còn luật brute force của Wazuh **100202** (level 8).

**Quyết định: ghi nhận là giới hạn đã biết, KHÔNG thêm luật/tín hiệu mới.** Căn cứ:
- Nâng mức 100202 lên ≥ 10 sẽ va vào C4 (luật này báo nhầm sau NAT) → chọn một trong hai không được cả hai.
- Thêm tín hiệu đếm `wrong_password`/username-thật quay lại đúng vấn đề **báo nhầm** mà quyết định 2026-11-10 vừa
  bỏ (5 người thật sau một NAT gõ nhầm là đủ).
- Password spraying trên username thật đã nằm trong phần "giới hạn & biến thể bypass" của `docs/scenarios.md`
  (tầng phát hiện mềm, evadable theo bản chất) — đúng với định vị chống "hiện trường giả".
- Thứ chặn thiệt hại ở đây không phải detection mà là mật khẩu mạnh + khóa tài khoản qua `/internal/lock`.

### C3 (tuần 7) — KB3a không có tín hiệu hành vi (control thuần túy)

**Hiện trạng:** KB3a (rò token qua Referer) được chặn hoàn toàn bằng **control quyết định** (`TOKEN_IN_URL=off` +
Referrer-Policy mặc định); module hành vi `behavior.py` không phát sự kiện nào cho KB3a (không có bước nào gọi nó
trong luồng này).

**Quyết định: ghi nhận là giới hạn, không thêm tín hiệu hành vi cho KB3a trong phạm vi đồ án.** Ý tưởng G3(b) —
"cùng một access token dùng từ ≥ 2 IP khác nhau" — vẫn **để mở (chưa chốt)**: nó bắt việc *dùng lại* token bị lộ,
không bắt việc *rò*, và dễ báo nhầm với mobile/roaming/NAT; nếu làm sẽ là một tín hiệu mới cần baseline riêng,
nằm ngoài phạm vi tuần 7.

### C4 (tuần 7) — Rule 100202 báo nhầm sau NAT

**Hiện trạng:** 100202 ("10+ login sai trong 2 phút từ một IP", Wazuh tự đếm) báo nhầm với traffic hợp lệ sau NAT
(`report-week6.md` §4.3: 10 lần nổ nhầm ở hai lượt baseline B và C, chỉ do nhiều người thật chung một IP ra ngoài).

**Quyết định: KHÔNG gắn active response cho 100202.** Giữ luật ở level 8 làm **tín hiệu quan sát**, không cho nó
chặn IP (chặn 100202 = chặn nhầm cả một NAT 15 phút). Việc chặn IP chỉ gắn **100210** (stuffing — chỉ đếm
`unknown_user`, không báo nhầm sau khi đổi cách đếm) và **100241** (hammering) theo `<rules_id>` — nhất quán với
ràng buộc "active response gắn `<rules_id>`, không gắn `<level>`" (CLAUDE.md, `deploy/wazuh/minishop_rules.xml`).

### Còn mở: C2 riêng của tuần 6 (lần thử bị chặn ở After không có cảnh báo mức cao)

Ở After, KB3b (DPoP chặn ở bước proof → log `invalid_dpop`, luật 100204 **level 5**) và KB4 (`PROPERTY_AUTHZ` trả
422 → chỉ còn dòng `request` level 3) không để lại cảnh báo level ≥ 10. Control vẫn chặn đúng, nhưng người vận hành
không "thấy" có người đang thử. **Chưa chốt** (Thiện chưa quyết nâng mức hay chỉ nêu trong báo cáo) — giữ nguyên là
điểm mở, đề xuất hướng record-only (nêu trong báo cáo như một đánh đổi: không cảnh báo ồn cho mỗi 422/401 hợp lệ).

## 10. Nội dung giải trình góp ý GVHD (G1–G4, buổi báo cáo tuần 5–6, 2026-11-19)

Phần này viết sẵn để đưa vào slide và chương kết quả của báo cáo cuối kỳ. Ánh xạ góp ý ở `report-week6.md` §6.

### G1 — Luật phân tích hành vi KB1 (credential stuffing)

`backend/app/behavior.py` → `record_login_failure()` kiểm **hai** tín hiệu, cả hai dùng Redis sorted set làm cửa
sổ trượt (`_count()`: `ZREMRANGEBYSCORE` bỏ phần tử ngoài cửa sổ → `ZADD` → `ZCARD` đếm → `EXPIRE`):

1. **`stuffing_suspect`** — khóa `behavior:kb1:<src_ip>`, *member = username, score = epoch*. Vì member là
   username nên cùng một username gõ lại chỉ cập nhật score, `ZCARD` vẫn đếm **số username KHÔNG TỒN TẠI khác nhau**
   từ một IP. **Chỉ đếm `login_result == "unknown_user"`** (chốt 2026-11-10). Ngưỡng `kb1_failed_usernames_threshold`
   = **8** / `kb1_window_s` = **600 s**. Mỗi khóa phát tối đa 1 lần/cửa sổ (`_first_in_window()` = `SET NX EX`).
2. **`login_fail_global`** — một khóa duy nhất `behavior:global_login`, *member = request_id* (uuid, mỗi lần fail
   đếm 1) → **tổng login sai toàn hệ thống** (mọi IP, cả `unknown_user` lẫn `wrong_password`). Ngưỡng **50 / 60 s**.
   Bắt kiểu **rải IP** mà bộ đếm theo IP ở (1) bỏ sót. **Chỉ cảnh báo, không chặn IP** (không có IP kẻ tấn công cụ thể).

Luồng → Wazuh: `log_behavior()` ghi một dòng JSON `log_type:behavior` (vd `event_type:"stuffing_suspect",
src_ip, count:8, window_s:600, threshold:8`) → decoder `minishop_decoder.xml` + rule **100130** (level 3, khớp
decoder) → rule **100210** (level 10, `event_type=stuffing_suspect`) và **100211** (level 10,
`event_type=login_fail_global`) trong `deploy/wazuh/minishop_rules.xml`. Active response **chỉ** gắn 100210 (mang
`src_ip` của kẻ tấn công) và 100241; **không** gắn 100211 (không mang IP) — xem §9/C4.

### G2 — Chuỗi kiểm quyền sở hữu KB2 (BOLA): "truy đơn → truy là ai → đơn có phải của họ không"

Request `GET /api/orders/{id}` kèm access token (`backend/app/routers/orders.py` → `get_order()`):

1. **Truy là ai:** `auth.get_current_user` giải mã token → `sub` = `user_id`; **role đọc từ DB, không lấy từ JWT**
   (CLAUDE.md §6) → có `user.id`, `user.role`.
2. **Nạp đơn:** `_get_order_or_404()` lấy đơn theo id (chưa tồn tại thì giữ `None`).
3. **Đếm nếu là đơn lạ:** gọi `behavior.record_foreign_order_access()` **TRƯỚC** khi kiểm quyền/tồn tại, ở **cả hai**
   trạng thái cờ (`§15.9`), khi `order is None` **hoặc** `order.user_id != user.id`. Khóa `behavior:kb2:<user_id>`,
   *member = order_id* → `ZCARD` = số đơn lạ khác nhau. Ngưỡng **5 / 300 s** → phát `bola_suspect` kèm `user_id`,
   `count`, `owned_count` (tổng đơn user thực sự sở hữu, để Wazuh đánh giá mức nghiêm trọng).
4. **Đơn có phải của họ không:** nếu `OBJECT_AUTHZ=on` **và** `user.role` không thuộc staff/manager/admin **và**
   `order.user_id != user.id` → **404** (After chặn; §16 cho phép chủ đơn *hoặc* staff/manager/admin). Before
   (`OBJECT_AUTHZ=off`): trả 200, đọc được đơn người khác (`# INTENTIONAL-VULN (Before)`).

Luồng → phản ứng: `bola_suspect` → rule **100220** (level 10, ghi `user_id`, `count`, `owned_count`) →
`deploy/wazuh/revoke_session.sh` gọi `POST /internal/revoke` (thu hồi token theo `user_id`). Lưu ý: thu hồi token
**không** ngăn đăng nhập lại; thứ giữ thiệt hại ở 0 là `OBJECT_AUTHZ` (control quyết định). `/api/orders/{id}/invoice`
cố ý không kiểm quyền ở cả hai trạng thái (biến thể KB2) — vẫn lộ.

### G3 — Luồng KB3a: token lộ lúc nào, bị dùng lại lúc nào; đổi sang quảng cáo pop-up

**Luồng (Before, `TOKEN_IN_URL=on`):**
1. Nạn nhân bấm link `https://192.168.50.30/kb3a/?access_token=<TOKEN>` (app Before cố ý chấp nhận token trên query).
2. Trang `/kb3a/` bật **quảng cáo pop-up**; creative (ảnh) của quảng cáo tải cross-origin từ collector Kali
   (`https://192.168.50.10:8443/p.png`). **→ Token lộ tại thời điểm này** (page load): Nginx đặt `Referrer-Policy:
   unsafe-url` cho `/kb3a/` nên trình duyệt gắn **nguyên URL kèm `?access_token=`** vào header `Referer` của request ảnh.
3. Collector đọc `Referer`, tách token, **phát lại** `GET /api/me` → **200**. **→ Token bị dùng lại tại thời điểm này.**

**After (`TOKEN_IN_URL=off`):** Nginx không đặt `unsafe-url` → `Referer` chỉ còn origin `https://192.168.50.30/`,
không có token; thêm nữa app từ chối `?access_token=` (401). Hai lớp cùng chặn — **control quyết định**, không bypass
bằng đổi tham số phía attacker.

**Đã làm theo G3(c) (2026-11-27):** `frontend/public/kb3a/index.html` đổi từ ảnh ẩn 1×1 thành **quảng cáo pop-up
thật** (banner + nút đóng), creative chính là ảnh tải từ collector — **cơ chế rò rỉ không đổi** (vẫn là một request
ảnh cross-origin kéo theo `Referer`), chỉ trình bày giống quảng cáo đời thực. Chạy lại demo phải bake lại image Nginx
(`up -d --build`) rồi chụp lại ảnh trình duyệt thật.

**G3(a) "tại sao mất time":** ý này **chưa rõ**, cần hỏi lại cô (ghi ở `report-week6.md` §6). **G3(b)** (KB3a không có
tín hiệu hành vi): đã chốt là giới hạn — xem §9/C3.

### G4 — Ký DPoP: ký gì, verify gì (RFC 9449) + xoay vòng token

**Proof** là một JWT ngắn client tự ký cho **mỗi** request (`common/dpop.py`, `frontend/src/api/dpop.ts`):
- Header: `typ = "dpop+jwt"`, `alg = "ES256"`, `jwk` = khóa EC P-256 **công khai** của client.
- Payload: `htm` (method), `htu` (URL đích, không query), `iat` (thời điểm ký), `jti` (id duy nhất), `ath`
  (= base64url(sha256(access token)) — gắn proof với đúng token).

Server kiểm **8 bước** trong `backend/app/dpop.py` → `verify_proof()` (trả `jkt` = thumbprint RFC 7638 của khóa):
1. `typ == "dpop+jwt"`. 2. `alg == "ES256"` (chặn `none`/HS256). 3. `jwk` là EC P-256 công khai, **không** có `d`
(khóa riêng). 4. Chữ ký khớp đúng `jwk` trong header; bắt buộc có `jti/htm/htu/iat`. 5. `htm` khớp method và `htu`
khớp `PUBLIC_BASE_URL + path` (dựng từ địa chỉ thật, không từ Host do client đặt). 6. `|now - iat| ≤ cửa sổ`
(`dpop_iat_window_s`). 7. `ath` khớp hash của access token (khi có access token). 8. `jti` dùng **một lần**:
`SET NX` khóa `dpop_jti:<jkt>:<jti>` hết hạn `2×cửa sổ` → proof phát lại bị từ chối.

**Gắn token với khóa:** access token mang `cnf.jkt`, refresh token lưu kèm `jkt`; `auth.py` so `jkt` trả về từ
`verify_proof` với `cnf.jkt`/`jkt` của token — **kiểm TRƯỚC bước rotation**. Nên ở KB3b After: kẻ tấn công có cookie
refresh nhưng **không** có khóa riêng → bị chặn ở bước proof (401) **trước** khi family bị khai tử → **nạn nhân không
mất phiên** (khác rotation-only, nơi replay làm khai tử cả family, rule 100230 level 12).

## 11. Kết quả đo định lượng 10 lượt (2026-11-27)

Công cụ `attacks/measure.py` chạy **từ Kali** (192.168.50.10) nhắm `https://192.168.50.30`, mỗi kịch bản **10
lượt/trạng thái**, báo trung vị kèm min/max (đề cương mục 7). Số liệu thô: `reports/Tuan7/measure_before.json`,
`measure_after.json`, `measure_after_kb1_reset.json` và `*_log.txt`. **Báo cáo đầy đủ kèm ảnh:
`reports/Tuan7/BaoCao_Tuan7.docx`** (12 ảnh thật).

| KB | Before (thiệt hại · trung vị) | After (thiệt hại · trung vị) | Control quyết định |
|---|---|---|---|
| KB1 | 5/5 tài khoản yếu bị chiếm · **65,03 s** | 1 tài khoản rồi IP bị chặn · **28,36 s** | phát hiện + chặn IP (không có control tất định) |
| KB2 | đọc 20/20 đơn lạ · **4,71 s** | 1 đơn của mình, 19 lạ → 404 · **4,83 s** | `OBJECT_AUTHZ=on` |
| KB3b | reuse refresh thành công · **2,24 s** | 401 DPoP chặn, nạn nhân giữ phiên · **2,27 s** | `DPOP=on` |
| KB4 | privesc customer→admin **9/10** · **0,27 s** | 422 bị chặn, role giữ nguyên · **0,27 s** | `PROPERTY_AUTHZ=on` |

KB3a (pop-up, cần trình duyệt thật nên không có cột thời gian): Before token lộ qua Referer → replay `/api/me`
= 200; After Referer chỉ còn origin, token không lộ. Ảnh: `reports/Tuan7/screenshots/kb3a_popup_before.png`,
`kb3a_popup_after.png` (đã đổi sang **quảng cáo pop-up** theo GVHD G3c, bake lại image Nginx 2026-11-27).

**Ghi chú phương pháp (minh bạch, ghi trong `meta` của file JSON):**

- **KB1-After** chạy với `--reset-behavior` (flush `behavior:*` trong Redis trước mỗi lượt): `stuffing_suspect`
  (rule 100210, điều khiển chặn IP) chỉ phát tối đa **1 lần/cửa sổ 600s/IP**; không reset thì chỉ lượt đầu trong
  cửa sổ bị chặn (các lượt sau chiếm trọn 5 tài khoản). Dữ liệu 10 lượt **không** reset lưu ở
  `data.kb1.after_no_reset_raw` để đối chiếu.
- **KB4-Before** chạy với `--reset-account` (mở khoá + hạ role `trang` về customer trước mỗi lượt): mỗi lần
  privesc thành công, audit `role_change` → Wazuh **100261** → `revoke_session.sh` **khoá tài khoản** — lớp
  Wazuh/active response chạy **độc lập** với cờ Before của app (phát hiện khi đo). 1/10 lượt lỗi do đua thời gian
  với lệnh khoá của lượt trước.
- `ar_log_*.txt` (active-responses.log) cần quyền root nên thu bằng sudo tay; `wazuh_rules.json` cần đăng nhập
  Wazuh API — luật nguồn nằm ở `deploy/wazuh/minishop_rules.xml`. Minh chứng AR/Wazuh dùng ảnh trong docx (mục 6).
