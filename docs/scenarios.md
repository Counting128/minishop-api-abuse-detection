# Kịch bản tấn công (KB1 / KB2 / KB3)

Nguồn quyết định: CLAUDE.md §11, §15.7.

## KB1 – Credential stuffing phân tán

- 500 cặp tài khoản/mật khẩu, mỗi cặp thử 1 lần, qua 20 IP (~25 tài khoản/IP), dưới ngưỡng rate limit.
- Biến thể: giả mạo `X-Forwarded-For` khi `TRUST_ANY_XFF=on`.
- Dữ liệu combo: `attacks/kb1_combos.txt` (sinh bởi `seed.py`, xem `docs/seed-data.md`).

## KB2 – BOLA

- User hợp lệ dùng ffuf duyệt `/api/orders/{id}`.
- Biến thể: khai thác `/api/orders/{id}/invoice` (cố ý không kiểm quyền ở cả hai trạng thái).

## KB3 – Đánh cắp token

- **3a**: access token trong URL (`TOKEN_IN_URL=on`), trang tải ảnh từ Kali nên token lộ qua header `Referer`; Kali phát lại.
  - Trang tấn công tạm thời là **HTML tĩnh tối giản**, chưa cần framework (§15.7).
  - Cấu hình `Referrer-Policy: unsafe-url`: xem `docs/token-design.md` §8.
- **3b**: refresh token bị lộ (giả định qua log/bản sao lưu); chạy với rotation bật, DPoP tắt (`TOKEN_ROTATION=on`, `DPOP=off`), rồi bật DPoP.

## Giới hạn & biến thể bypass (đưa vào báo cáo)

Phân tầng phòng thủ để trình bày trung thực, tránh "hiện trường giả":

- **Đảm bảo cứng (deterministic, không bypass bằng đổi tham số)**: `OBJECT_AUTHZ`, `TOKEN_ROTATION` (phát hiện tái sử dụng), `DPOP`. Attacker đổi tốc độ/phân tán/ID bao nhiêu cũng không lách được một phép kiểm quyền sở hữu, một lần khai tử family khi replay, hay yêu cầu chứng minh sở hữu khóa.
- **Phát hiện mềm (defense-in-depth, evadable theo bản chất)**: module hành vi + ngưỡng + Wazuh. **Chủ động nêu và tự demo** các biến thể vượt ngưỡng:
  - KB1 low-and-slow: giãn dưới `5 username/600s` mỗi `src_ip`, hoặc rải thêm IP → không nổ `stuffing_suspect`.
  - KB2: fuzz chậm dưới `5 order lạ/300s` trên một token, hoặc xoay nhiều token → không nổ `bola_suspect`. (Nhưng với `OBJECT_AUTHZ=on` vẫn **403**, nên thiệt hại = 0 dù không phát hiện.)
- **Ngưỡng**: hiệu chỉnh từ baseline Locust, không chọn số cho vừa kịch bản tấn công.

Kết luận khung đánh giá: detection sớm là lớp bổ trợ; chặn thiệt hại thật dựa vào ba control deterministic.

## Ngoài phạm vi

scraping, XSS, GraphQL, mobile, học máy, DDoS.
