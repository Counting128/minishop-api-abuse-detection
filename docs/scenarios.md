# Kịch bản tấn công (KB1 / KB2 / KB3 / KB4)

Nguồn quyết định: CLAUDE.md §11, §15.7; KB4 và các thay đổi theo role: `docs/authz.md` §16 (chốt 2026-10-24).

## KB1 – Credential stuffing phân tán

- 500 cặp tài khoản/mật khẩu, mỗi cặp thử 1 lần, qua 20 IP (~25 tài khoản/IP), dưới ngưỡng rate limit.
- Biến thể: giả mạo `X-Forwarded-For` khi `TRUST_ANY_XFF=on`.
- Dữ liệu combo: `attacks/kb1_combos.txt` (sinh bởi `seed.py`, xem `docs/seed-data.md`).
- **Demo video (Burp):** dùng Burp để làm rõ vai trò của `X-Forwarded-For`. Before (`TRUST_ANY_XFF=on`): mỗi
  request mang một IP khác nhau nên log và Dashboard ghi IP giả, không bị chặn theo IP. After
  (`TRUST_ANY_XFF=off`): hệ thống dùng IP thật của kết nối, cộng module hành vi đếm `unknown_user` theo IP →
  `stuffing_suspect` (100210) chặn IP. Số liệu 10 lượt vẫn đo bằng `attacks/kb1_stuffing.py`.
- **Tài khoản lộ trước ngưỡng (tuần 9):** After vẫn mất 1 tài khoản trước khi IP vượt ngưỡng. Lúc IP bị gắn cờ, app truy
  ngược các lần đăng nhập thành công từ IP đó → `stuffing_compromise` → 100212 → **khóa tài khoản**, thu hồi phiên của
  kẻ tấn công; chủ tài khoản đăng nhập nhận 423, admin mở khóa (100270).

## KB2 – BOLA

- User hợp lệ (role `customer`) dùng ffuf duyệt `/api/orders/{id}`.
- Biến thể: khai thác `/api/orders/{id}/invoice` (cố ý không kiểm quyền ở cả hai trạng thái).
- Từ §16: `OBJECT_AUTHZ=on` cho phép chủ đơn **hoặc** staff/manager/admin xem đơn; attacker là customer nên
  kịch bản không đổi.
- **Demo video (Burp):** mở đầu bằng một request recon trong Burp (xem đơn của chính mình) để thấy cấu trúc
  request, rồi quét `/api/orders/{id}` của người khác. Before đọc được đơn lạ; After bị **404**, vượt ngưỡng
  `bola_suspect` (100220) → khóa tài khoản. Phần tuần 9: chủ tài khoản đăng nhập đúng mật khẩu nhận **423**
  (liên hệ CSKH), admin mở khóa qua trang quản lý (`POST /api/admin/users/{id}/unlock`, audit 100270). Khi
  `DPOP=on`, mỗi request trong Burp kèm proof sinh bằng `attacks/burp_dpop.py` (chạy lại trước mỗi lần Send).
- **Dữ liệu đã lộ (tuần 9):** khi `BEHAVIOR_MODULE=on`, mỗi lần server thực sự trả đơn của người khác (`/{id}` khi
  `OBJECT_AUTHZ=off`, `/invoice` ở cả hai trạng thái) → `foreign_object_read` → 100221 (chỉ cảnh báo, không ngưỡng nên
  dò chậm vẫn bị thấy). Profile Before tắt module nên trong demo chỉ thấy ở After, cảnh `/invoice`.

## KB3 – Đánh cắp token

- **3a**: SPA bị nhúng một "SDK quảng cáo" ĐỘC HẠI (mô phỏng dependency bị cài cắm / malvertising) chạy TRONG origin của shop. Nạn nhân (đã đăng nhập) mở trang sản phẩm; script hook `window.fetch` trộm access token trong bộ nhớ rồi hiện pop-up quảng cáo giữa màn hình. Nút "×" trông như để đóng nhưng MỞ TAB MỚI sang máy kẻ tấn công kèm token trên query (`?t=`); nạn nhân vẫn ở lại shop, tưởng chỉ lỡ tay. Dùng Burp proxy trình duyệt nạn nhân để thấy request điều hướng `GET /uu-dai?t=<token>` sang Kali.
  - **Đã cài:** SDK độc hại `frontend/src/kb3a/malicious-ad.tsx` nhúng vào bundle SPA (`main.tsx`), bật bằng link chiến dịch `?kb3a` trên trang sản phẩm (đổi từ trang tĩnh `/kb3a/` + rò Referer → malvertising trên SPA, tuần 9 2026-12-11; lý do: trang `/kb3a/` riêng với token-in-URL bị đánh giá là kịch bản giả, không thực tế). Máy thu thập phía Kali: `attacks/kb3a_collector.py` (đọc token từ `?t=`, phát lại `/api/me`, trả trang HTML "ưu đãi" cho nạn nhân).
  - **Vì sao token lộ dù chỉ nằm trong bộ nhớ:** mã chạy cùng origin hook được `fetch` nên đọc header `Authorization`; token in-memory chỉ chống đọc lại sau F5/XSS-để-dành, KHÔNG chống mã đang chạy. CSP của SPA (`default-src 'self'`) chặn script bên thứ ba và mọi kênh exfil (`connect/img/form`) sang origin khác, nhưng KHÔNG chặn mã trong bundle `'self'` và KHÔNG chặn điều hướng top-level (không có `navigate-to`) — đó là kênh exfil của cú bấm ×.
  - **Before → After (control = `DPOP`):** Before (`DPOP=off`) token là Bearer → Kali phát lại 200, chiếm tài khoản. After (`DPOP=on`) token gắn khóa `extractable=false` của trình duyệt nạn nhân (`src/api/dpop.ts`) → script vẫn trộm được chuỗi token nhưng Kali không ký nổi proof ở máy khác → phát lại **401**. DPoP (một control quyết định) là lớp vô hiệu hóa token bị trộm; xem `docs/token-design.md` §8.
- **3b**: refresh token bị lộ (giả định qua log/bản sao lưu); chạy với rotation bật, DPoP tắt (`TOKEN_ROTATION=on`, `DPOP=off`), rồi bật DPoP.
  - **Demo video (Burp):** chặn request `/auth/refresh` của nạn nhân trong Burp rồi phát lại cookie đó từ máy
    kẻ tấn công. Before (DPoP off): dùng lại refresh token cũ → rotation phát hiện tái sử dụng, khai tử cả
    family. After (DPoP on): kẻ tấn công chỉ có khóa của chính mình (proof từ `burp_dpop.py` ký bằng khóa đó),
    `jkt` không khớp token của nạn nhân → **401** ngay ở bước kiểm DPoP, trước cả rotation; nạn nhân giữ phiên
    (100231, chỉ cảnh báo).

## KB4 – Mass assignment / leo quyền (OWASP API3:2023)

Chi tiết thiết kế: `docs/authz.md` §16.6.

- Customer hợp lệ gửi `PATCH /api/me` với `{"full_name": "...", "role": "admin"}`.
- Before (`PROPERTY_AUTHZ=off`): handler gán mọi trường → **200, customer thành admin** chỉ bằng một request.
- After (`PROPERTY_AUTHZ=on`): schema chỉ nhận `full_name`, `email`, trường lạ → **422**.
- Chuỗi demo: leo thành admin → `GET /api/orders/{id}` đọc mọi đơn **kể cả khi `OBJECT_AUTHZ=on`** (admin
  được phép) → các control phải bật cùng nhau.
- Phát hiện: sự kiện `role_change` qua route khác `PATCH /api/admin/users/{id}/role` → rule Wazuh mức cao.
  Không dựa vào ngưỡng nên không lách được bằng pacing.
- **Demo video (Burp):** chặn một `PATCH /api/me` hợp lệ trong Burp rồi thêm trường `role` vào body cho trực
  quan. Before → **200**, customer lên admin; After → **422**, trường lạ bị từ chối. Khi `DPOP=on` kèm proof
  từ `attacks/burp_dpop.py` cho đúng `PATCH /api/me` (kẻ tấn công dùng chính tài khoản của mình nên có khóa;
  thứ chặn là `PROPERTY_AUTHZ`, không phải DPoP).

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
  - KB3a (SDK quảng cáo độc hại trộm token trong origin): ở Before **không có tín hiệu** — phát lại từ máy khác nhìn như request hợp lệ. Lớp vô hiệu hóa là control `DPOP` (token gắn khóa, không dùng được ở máy khác), không phải phát hiện hành vi. Từ tuần 9, ở After lần phát lại bị chặn sinh `access_key_mismatch` → 100232 (chỉ cảnh báo). Bước token rời trình duyệt sang Kali vẫn không nhìn thấy từ server (C3, `docs/report-week7.md` §9).
- **Ngưỡng**: hiệu chỉnh từ baseline Locust, không chọn số cho vừa kịch bản tấn công.

Kết luận khung đánh giá: detection sớm là lớp bổ trợ; chặn thiệt hại thật dựa vào ba control deterministic.

## Ngoài phạm vi

scraping, XSS, GraphQL, mobile, học máy, DDoS.
