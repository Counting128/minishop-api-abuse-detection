# Phản ứng tự động (Wazuh active response)

Nguồn quyết định: CLAUDE.md §10. **Việc của Thiện.**

- **KB1**: chặn IP 15 phút bằng file map module `geo` của Nginx rồi reload (KHÔNG dùng iptables INPUT, vì Docker bỏ qua chain này). Tài khoản đăng nhập thành công từ IP bị gắn cờ (kể cả trước lúc gắn cờ) → app ghi `stuffing_compromise` → 100212 → **khóa tài khoản** qua `/internal/lock` (tuần 9; thay cho ý tưởng tương quan thuần Wazuh, vì alert 100210 không có `user_id`).
- **KB2**: khóa tài khoản qua `/internal/lock` (kèm thu hồi token, tự mở sau `LOCK_DEFAULT_S`). Tuần 8 đổi từ `/internal/revoke`: kẻ dò là user hợp lệ, chỉ thu hồi token thì đăng nhập lại và đọc tiếp `/invoice` (`report-week8.md`).
- **KB3**: API đã tự thu hồi; Wazuh chỉ cảnh báo (100230, 100231, 100232).

## Ma trận phản ứng theo độ tin cậy (tuần 9)

| Tầng | Tín hiệu | Luật | Phản ứng tự động |
| --- | --- | --- | --- |
| T1 chắc chắn, đã lộ / đã leo quyền | `stuffing_compromise`, `role_change` qua route lạ | 100212, 100261 | Khóa tài khoản **đến khi admin mở** + thu hồi token |
| T2 đã lộ nhưng không khóa (giữ số liệu / không đá nạn nhân) hoặc bị control chặn | `foreign_object_read`, `access_key_mismatch`, `refresh_key_mismatch`, `mass_assignment_attempt`, `refresh_reuse` | 100221, 100232, 100231, 100262, 100230 | Chỉ cảnh báo (100230: app đã tự khai tử family) |
| T3 theo ngưỡng, lách được | `stuffing_suspect`, `bola_suspect`, hammering | 100210, 100220, 100241 | Chặn IP 15 phút / khóa tài khoản 15 phút (tự mở, để báo nhầm tự khỏi) |
| T4 toàn hệ thống, không gắn được IP/user | `login_fail_global`, brute force, đăng nhập vào tài khoản bị khóa (gộp) | 100211, 100202, 100205 | Chỉ cảnh báo |

Khôi phục sau khi khóa: khách nhận 423 "liên hệ CSKH"; trang Quản lý user hiện lý do + luật gây khóa + khóa tạm hay
đến khi mở; admin mở khóa (100270). KB4: admin phải tự hạ role về `customer` trước khi mở khóa (active response không
trả role về). Hướng phát triển: gửi email/SMS cho
khách và bắt đổi mật khẩu trước khi mở khóa (`reports/Tuan9/report-week9.md` §5).

Chi tiết thao tác chặn IP: ghi đè `deploy/nginx/blocklist.map` **tại chỗ (cùng inode)** rồi `nginx -s reload`,
không tạo file mới — xem `docs/lab-setup.md` §3b và `docs/report-week1.md`.
Endpoint `/internal/revoke`, `/internal/lock` và lựa chọn revoke theo `user_id`: xem `docs/token-design.md` §7.

> **Chốt 2026-11-27 (C4, `docs/report-week7.md` §9):** active response **chỉ** gắn theo `<rules_id>` 100210 (stuffing) và 100241 (hammering). **KHÔNG** gắn 100202 (brute force Wazuh tự đếm): luật này báo nhầm với traffic hợp lệ sau NAT (`report-week6.md` §4.3), chặn nó = chặn nhầm cả một NAT.
