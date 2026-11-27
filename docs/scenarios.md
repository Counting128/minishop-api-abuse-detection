# Kịch bản tấn công (KB1 / KB2 / KB3 / KB4)

Nguồn quyết định: CLAUDE.md §11, §15.7; KB4 và các thay đổi theo role: `docs/authz.md` §16 (chốt 2026-10-24).

## KB1 – Credential stuffing phân tán

- 500 cặp tài khoản/mật khẩu, mỗi cặp thử 1 lần, qua 20 IP (~25 tài khoản/IP), dưới ngưỡng rate limit.
- Biến thể: giả mạo `X-Forwarded-For` khi `TRUST_ANY_XFF=on`.
- Dữ liệu combo: `attacks/kb1_combos.txt` (sinh bởi `seed.py`, xem `docs/seed-data.md`).

## KB2 – BOLA

- User hợp lệ (role `customer`) dùng ffuf duyệt `/api/orders/{id}`.
- Biến thể: khai thác `/api/orders/{id}/invoice` (cố ý không kiểm quyền ở cả hai trạng thái).
- Từ §16: `OBJECT_AUTHZ=on` cho phép chủ đơn **hoặc** staff/manager/admin xem đơn; attacker là customer nên
  kịch bản không đổi.

## KB3 – Đánh cắp token

- **3a**: access token trong URL (`TOKEN_IN_URL=on`), trang bật quảng cáo pop-up tải ảnh (creative) từ Kali nên token lộ qua header `Referer`; Kali phát lại.
  - **Đã cài:** trang nạn nhân `frontend/public/kb3a/index.html`, phục vụ tại `https://<Web Server>/kb3a/` (HTML tĩnh
    quảng cáo pop-up — đổi từ ảnh 1×1 theo góp ý GVHD G3c, 2026-11-27 — bake trong image Nginx). Máy thu thập phía Kali: `attacks/kb3a_collector.py` (in Referer, tách token,
    phát lại `/api/me`).
  - `Referrer-Policy: unsafe-url` đặt ở Nginx theo cờ `TOKEN_IN_URL` (snippet `referrer_on/off.conf`, chỉ cho `/kb3a/`,
    không cho SPA); xem `docs/token-design.md` §8.
  - **Mixed-content:** trang là HTTPS nên ảnh mồi cũng phải HTTPS, nếu không trình duyệt chặn request (không rò). Kali
    chạy collector có `--cert/--key`; máy nạn nhân phải tin cert đó.
  - **Before → After:** Before token lộ nguyên trong Referer → phát lại 200. After: Nginx không đặt unsafe-url (trình
    duyệt chỉ gửi origin, không query) **và** app từ chối `?access_token=` (401) — hai lớp cùng chặn. Đã kiểm e2e bằng
    Chrome headless + collector.
- **3b**: refresh token bị lộ (giả định qua log/bản sao lưu); chạy với rotation bật, DPoP tắt (`TOKEN_ROTATION=on`, `DPOP=off`), rồi bật DPoP.

## KB4 – Mass assignment / leo quyền (OWASP API3:2023)

Chi tiết thiết kế: `docs/authz.md` §16.6.

- Customer hợp lệ gửi `PATCH /api/me` với `{"full_name": "...", "role": "admin"}`.
- Before (`PROPERTY_AUTHZ=off`): handler gán mọi trường → **200, customer thành admin** chỉ bằng một request.
- After (`PROPERTY_AUTHZ=on`): schema chỉ nhận `full_name`, `email`, trường lạ → **422**.
- Chuỗi demo: leo thành admin → `GET /api/orders/{id}` đọc mọi đơn **kể cả khi `OBJECT_AUTHZ=on`** (admin
  được phép) → các control phải bật cùng nhau.
- Phát hiện: sự kiện `role_change` qua route khác `PATCH /api/admin/users/{id}/role` → rule Wazuh mức cao.
  Không dựa vào ngưỡng nên không lách được bằng pacing.

## Giới hạn & biến thể bypass (đưa vào báo cáo)

Phân tầng phòng thủ để trình bày trung thực, tránh "hiện trường giả":

- **Đảm bảo cứng (deterministic, không bypass bằng đổi tham số)**: `OBJECT_AUTHZ`, `PROPERTY_AUTHZ`, `TOKEN_ROTATION` (phát hiện tái sử dụng), `DPOP`. Attacker đổi tốc độ/phân tán/ID bao nhiêu cũng không lách được một phép kiểm quyền sở hữu, một whitelist trường được sửa, một lần khai tử family khi replay, hay yêu cầu chứng minh sở hữu khóa.
- **Phát hiện mềm (defense-in-depth, evadable theo bản chất)**: module hành vi + ngưỡng + Wazuh. **Chủ động nêu và tự demo** các biến thể vượt ngưỡng:
  - KB1 low-and-slow: giãn dưới `8 username không tồn tại/600s` mỗi `src_ip`, hoặc rải thêm IP → không nổ `stuffing_suspect`.
    Từ 2026-11-10 tín hiệu này chỉ đếm `unknown_user`, nên danh sách toàn username có thật (password spraying) cũng lách được nó. Rải IP vẫn có thể nổ
    `login_fail_global` (tổng toàn hệ thống); đánh chậm dưới cả ngưỡng tổng thì không nổ gì.
  - KB2: fuzz chậm dưới `5 order lạ/300s` trên một user → không nổ `bola_suspect` (xoay/refresh token **không** reset bộ đếm vì khóa theo `user_id`). (Nhưng với `OBJECT_AUTHZ=on` vẫn **404**, nên thiệt hại = 0 dù không phát hiện.)
  - Nhiều tài khoản (Sybil, từ §16): đăng ký N tài khoản customer, mỗi tài khoản dò dưới ngưỡng → né
    ngưỡng theo tài khoản. Thiệt hại vẫn = 0 khi `OBJECT_AUTHZ=on`.
  - Dò tài khoản qua `POST /auth/register` ("username đã tồn tại"): chỉ giảm thiểu bằng rate limit + log, không loại bỏ hẳn.
  - KB3a (rò token qua Referer): **không có tín hiệu hành vi** — chặn hoàn toàn bằng control (`TOKEN_IN_URL=off` + Referrer-Policy). Ghi nhận là giới hạn (C3, `docs/report-week7.md` §9).
- **Ngưỡng**: hiệu chỉnh từ baseline Locust, không chọn số cho vừa kịch bản tấn công.

Kết luận khung đánh giá: detection sớm là lớp bổ trợ; chặn thiệt hại thật dựa vào ba control deterministic.

## Ngoài phạm vi

scraping, XSS, GraphQL, mobile, học máy, DDoS.
