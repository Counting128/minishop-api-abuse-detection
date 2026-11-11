# Module phân tích hành vi

Nguồn quyết định: CLAUDE.md §9, §15.2, §15.9. Cờ `BEHAVIOR_MODULE`.
Cài đặt: `backend/app/behavior.py` (Thiện, tuần 3); sự kiện ghi qua `logging_json.log_behavior`. Test: `backend/tests/test_behavior.py`.

> **Chốt 2026-11-03 (điểm 3 tuần 4, Bảo + Thiện):** KB2 khóa theo `user_id` (§4); tín hiệu phụ "tổng login sai"
> đếm **toàn hệ thống** và là event riêng `login_fail_global` (§3.1).

## 1. Nguyên tắc (§9)

- Middleware dùng Redis, cửa sổ trượt. **Chỉ đếm và ghi sự kiện, KHÔNG tự chặn.** Wazuh quyết định phản ứng qua active response.
- Phát cùng một sự kiện tối đa 1 lần mỗi cửa sổ cho mỗi khóa, tránh làm ngập log.

## 2. Ngưỡng khởi điểm (đặt trong `.env`, hiệu chỉnh bằng Locust)

- **KB1**: ≥ 8 `username` **không tồn tại** khác nhau (`unknown_user`) từ một `src_ip` trong 600 giây (cách đếm chốt 2026-11-10, §3).
  - **Con số 8 chốt 2026-11-11 (Bảo chốt, chờ Thiện xác nhận), thay cho 5**, từ số đo lab (`docs/report-week6.md` §4.6–§4.7): ở tải một NAT khoảng 86 lần đăng nhập / 10 phút với 2,5 % gõ sai username, ngưỡng 5 báo nhầm còn ngưỡng 8 thì không (61 phút, 0 sự kiện).
  - **Cái giá phải nêu trong báo cáo:** KB1 chuẩn bị bắt ở request thứ 10 thay vì thứ 5 (đã mất 1 tài khoản trước cảnh báo); lách bằng rải IP giả cần 72 IP thay vì 125 cho 500 combo; và ngưỡng 8 vẫn báo nhầm khi một IP có khoảng 120 lần đăng nhập / 10 phút với 8 % gõ sai username.
- **KB2**: ≥ 5 ID đơn hàng khác nhau không thuộc user, trên một **user** (`user_id`), trong 300 giây.
- **Tín hiệu phụ KB1** (`login_fail_global`): tổng số đăng nhập lỗi toàn hệ thống (chỉ để cảnh báo). Ngưỡng tạm `50` lần
  trong `60` giây — bộ đếm nhạy nhất với traffic thật, **phải hiệu chỉnh bằng Locust** (điểm 5 tuần 4).

## 3. Đếm credential stuffing — `stuffing_suspect` (§15.2)

- Chỉ đếm `unknown_user` theo `src_ip` (số username không tồn tại khác nhau); **loại trừ** `wrong_password`, `locked`, `invalid_dpop` và `success`.
  - **Chốt 2026-11-10 (tuần 5), thay cho "`unknown_user` + `wrong_password`":** đo Locust cho thấy mọi lượt có người gõ sai mật khẩu đều báo nhầm, vì 5 người thật sau cùng một NAT gõ nhầm trong 10 phút là đủ ngưỡng (`docs/report-week6.md` §4.2). Người thật gõ nhầm gần như luôn là `wrong_password`; lượt KB1 có 480/495 lần sai là `unknown_user`.
  - **Giới hạn phải nêu trong báo cáo:** kẻ tấn công có sẵn danh sách username thật (password spraying, combo từ chính hệ thống này) không sinh `unknown_user` nên **không** bị tín hiệu này bắt; chỉ còn `login_fail_global` (§3.1) và luật brute force 100202 của Wazuh.
- Login trả **401 chung chung** cho cả `unknown_user` và `wrong_password` (không lộ tài khoản nào tồn tại), nhưng log `log_type:auth` vẫn ghi `login_result` chính xác để module và Wazuh phân biệt được.

### 3.1. Tổng login sai toàn hệ thống — `login_fail_global`

- Một bộ đếm duy nhất (`behavior:global_login`), mỗi lần `unknown_user`/`wrong_password` từ **bất kỳ IP nào** tính 1.
- Mục đích: thấy được kiểu **rải IP** mà `stuffing_suspect` (theo IP) bỏ sót. Cũng lách được (đánh chậm dưới ngưỡng
  toàn cục, nhất là khi traffic thật đông) → tự demo ở điểm 6.
- **Chỉ cảnh báo, không active response**: không có IP cụ thể để chặn. `src_ip` trong log chỉ là IP của lần login sai
  làm vượt ngưỡng, không phải khóa đếm.

## 4. Đếm BOLA — `bola_suspect` (§15.9)

- Đếm gộp truy cập ở **cả `/api/orders/{id}` và `/api/orders/{id}/invoice`**, khóa theo **`user_id`** (chốt 2026-11-03).
  Lý do: khi `TOKEN_ROTATION=on` mỗi lần refresh/login sinh `jti` mới — khóa theo `token_id` thì kẻ dò chỉ cần refresh
  là bộ đếm về 0. Log vẫn ghi `token_id` để active response thu hồi đúng phiên. Giới hạn: nhiều tài khoản (Sybil) vẫn
  chia nhỏ được (`docs/authz.md` §16.7).
- `count` = số ID đơn hàng khác nhau **không thuộc user** (kể cả không tồn tại) mà user truy cập; kèm `owned_count`.
- Admin **bỏ qua** kiểm tra `OBJECT_AUTHZ` và **không** bị tính vào phép đếm BOLA.
