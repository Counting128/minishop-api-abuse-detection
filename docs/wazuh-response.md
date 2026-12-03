# Phản ứng tự động (Wazuh active response)

Nguồn quyết định: CLAUDE.md §10. **Việc của Thiện.**

- **KB1**: chặn IP 15 phút bằng file map module `geo` của Nginx rồi reload (KHÔNG dùng iptables INPUT, vì Docker bỏ qua chain này). Wazuh tương quan "đăng nhập thành công từ IP đã bị gắn cờ" → thu hồi phiên của tài khoản đó.
- **KB2**: khóa tài khoản qua `/internal/lock` (kèm thu hồi token, tự mở sau `LOCK_DEFAULT_S`). Tuần 8 đổi từ `/internal/revoke`: kẻ dò là user hợp lệ, chỉ thu hồi token thì đăng nhập lại và đọc tiếp `/invoice` (`report-week8.md`).
- **KB3**: API đã tự thu hồi; Wazuh chỉ cảnh báo.

Chi tiết thao tác chặn IP: ghi đè `deploy/nginx/blocklist.map` **tại chỗ (cùng inode)** rồi `nginx -s reload`,
không tạo file mới — xem `docs/lab-setup.md` §3b và `docs/report-week1.md`.
Endpoint `/internal/revoke`, `/internal/lock` và lựa chọn revoke theo `user_id`: xem `docs/token-design.md` §7.

> **Chốt 2026-11-27 (C4, `docs/report-week7.md` §9):** active response **chỉ** gắn theo `<rules_id>` 100210 (stuffing) và 100241 (hammering). **KHÔNG** gắn 100202 (brute force Wazuh tự đếm): luật này báo nhầm với traffic hợp lệ sau NAT (`report-week6.md` §4.3), chặn nó = chặn nhầm cả một NAT.
