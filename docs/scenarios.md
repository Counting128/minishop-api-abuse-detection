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

## Ngoài phạm vi

scraping, XSS, GraphQL, mobile, học máy, DDoS.
