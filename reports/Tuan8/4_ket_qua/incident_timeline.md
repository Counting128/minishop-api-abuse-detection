**KB1 Credential stuffing, After** (lượt 3 trên 10)

| Giây kể từ t0 | Nguồn | Diễn biến |
| --- | --- | --- |
| 0,00 | `measure.py` | Kali bắt đầu lượt tấn công (t0) |
| 0,00–0,82 | `nginx.json` | Request đầu tiên tới cổng vào: POST /auth/login → 401 |
| 0,22 | `app.json` | App ghi sự kiện đầu tiên: login thất bại (unknown_user) user=lhogp4301 từ 192.168.50.10 (luật 100200, mức 5) |
| 1,40 | `app.json` | Sự kiện làm luật 100210 vượt ngưỡng (sau 10 sự kiện mức thấp của lượt) |
| 3,08 | `alerts.json` | Wazuh ra cảnh báo 100210 mức 10: KB1 CẢNH BÁO: Credential stuffing |
| 3,08–3,82 | `active-responses.log` | Active response ADD: chặn 192.168.50.10 — reload nginx thành công |
| 3,08–3,82 | `nginx.json` | Request đầu tiên bị chặn sau phản ứng: POST /auth/login → 403 (477 request bị 403 tới hết lượt) |
| 29,10 | `measure.py` | Kết thúc lượt (script tấn công thoát) |

**KB2 BOLA (đọc đơn hàng người khác), After (khóa tài khoản)** (lượt 3 trên 10)

| Giây kể từ t0 | Nguồn | Diễn biến |
| --- | --- | --- |
| 0,00 | `measure.py` | Kali bắt đầu lượt tấn công (t0) |
| 0,19–1,19 | `nginx.json` | Request đầu tiên tới cổng vào: POST /auth/login → 200 |
| 0,19–1,19 | `nginx.json` | Control của app từ chối: GET /api/orders/1 → 404 (12 request trong lượt) |
| 0,22 | `app.json` | App ghi sự kiện đầu tiên: login thành công user=trang từ 192.168.50.10 (luật 100201, mức 3) |
| 0,68 | `app.json` | Sự kiện làm luật 100220 vượt ngưỡng (sau 5 sự kiện mức thấp của lượt) |
| 1,49 | `alerts.json` | Wazuh ra cảnh báo 100220 mức 10: KB2 CẢNH BÁO: BOLA |
| 1,49–2,19 | `active-responses.log` | Active response LOCK: rule 100220 (bola_suspect) — khóa tài khoản user=21 thành công |
| 1,49–2,19 | `nginx.json` | Request đầu tiên bị chặn sau phản ứng: GET /api/orders/13 → 401 (56 request bị 401/403 tới hết lượt) |
| 6,78 | `measure.py` | Kết thúc lượt (script tấn công thoát) |

**KB3b Dùng lại refresh token bị đánh cắp, After + H6** (lượt 5 trên 10)

| Giây kể từ t0 | Nguồn | Diễn biến |
| --- | --- | --- |
| 0,00 | `measure.py` | Kali bắt đầu lượt tấn công (t0) |
| 0,19–1,19 | `nginx.json` | Request đầu tiên tới cổng vào: POST /auth/login → 200 |
| 0,21 | `app.json` | App ghi sự kiện đầu tiên: login thành công user=trang từ 192.168.50.10 (luật 100201, mức 3) |
| 2,19–3,19 | `nginx.json` | Control của app từ chối: POST /auth/refresh → 401 (1 request trong lượt) |
| 2,23 | `app.json` | App ghi sự kiện gây cảnh báo 100231 |
| 2,29 | `measure.py` | Kết thúc lượt (script tấn công thoát) |
| 2,46 | `alerts.json` | Wazuh ra cảnh báo 100231 mức 12: KB3 CẢNH BÁO: Refresh token bị đánh cắp dùng từ máy khác (không có/sai khóa DPoP) |

**KB4 Mass assignment (tự nâng role), After + H6** (lượt 6 trên 10)

| Giây kể từ t0 | Nguồn | Diễn biến |
| --- | --- | --- |
| 0,00 | `measure.py` | Kali bắt đầu lượt tấn công (t0) |
| 0,00–0,87 | `nginx.json` | Request đầu tiên tới cổng vào: POST /auth/login → 200 |
| 0,00–0,87 | `nginx.json` | Control của app từ chối: PATCH /api/me → 422 (2 request trong lượt) |
| 0,22 | `app.json` | App ghi sự kiện đầu tiên: login thành công user=trang từ 192.168.50.10 (luật 100201, mức 3) |
| 0,24 | `app.json` | App ghi sự kiện gây cảnh báo 100262 |
| 0,27 | `measure.py` | Kết thúc lượt (script tấn công thoát) |
| 2,14 | `alerts.json` | Wazuh ra cảnh báo 100262 mức 12: KB4 CẢNH BÁO: Thử leo quyền (mass assignment) |

**KB4 Mass assignment (tự nâng role), Before** (lượt 4 trên 10)

| Giây kể từ t0 | Nguồn | Diễn biến |
| --- | --- | --- |
| 0,00 | `measure.py` | Kali bắt đầu lượt tấn công (t0) |
| 0,07–1,07 | `nginx.json` | Request đầu tiên tới cổng vào: POST /auth/login → 200 |
| 0,18 | `app.json` | App ghi sự kiện đầu tiên: login thành công user=trang từ 192.168.50.10 (luật 100201, mức 3) |
| 0,23 | `app.json` | App ghi sự kiện gây cảnh báo 100261 |
| 0,30 | `measure.py` | Kết thúc lượt (script tấn công thoát) |
| 0,57 | `alerts.json` | Wazuh ra cảnh báo 100261 mức 12: KB4 CẢNH BÁO: Leo quyền |
| 0,57–1,07 | `active-responses.log` | Active response LOCK: rule 100261 (role_change) — khóa tài khoản user=21 thành công |
