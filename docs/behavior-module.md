# Module phân tích hành vi

Nguồn quyết định: CLAUDE.md §9, §15.2, §15.9. Cờ `BEHAVIOR_MODULE`.
Cài đặt: `backend/app/behavior.py` (Thiện, tuần 3); sự kiện ghi qua `logging_json.log_behavior`. Test: `backend/tests/test_behavior.py`.

> **Chưa thống nhất (code đang lệch spec, chờ nhóm chốt):** KB2 hiện khóa theo `user_id` (spec §4 ghi `token_id`);
> tín hiệu phụ "tổng login sai" hiện đếm **theo IP** và dùng chung `event_type: stuffing_suspect` (spec §2 ghi toàn hệ thống).

## 1. Nguyên tắc (§9)

- Middleware dùng Redis, cửa sổ trượt. **Chỉ đếm và ghi sự kiện, KHÔNG tự chặn.** Wazuh quyết định phản ứng qua active response.
- Phát cùng một sự kiện tối đa 1 lần mỗi cửa sổ cho mỗi khóa, tránh làm ngập log.

## 2. Ngưỡng khởi điểm (đặt trong `.env`, hiệu chỉnh bằng Locust)

- **KB1**: ≥ 5 `username` khác nhau đăng nhập lỗi từ một `src_ip` trong 600 giây.
- **KB2**: ≥ 5 ID đơn hàng khác nhau không thuộc user, trên một token, trong 300 giây.
- **Tín hiệu phụ KB1**: tổng số đăng nhập lỗi toàn hệ thống (chỉ để cảnh báo). Ngưỡng tạm `50` lần trong `60` giây.

## 3. Đếm credential stuffing — `stuffing_suspect` (§15.2)

- Đếm các lần `unknown_user` + `wrong_password` theo `src_ip`; **loại trừ** `locked` và `success`.
- Login trả **401 chung chung** cho cả `unknown_user` và `wrong_password` (không lộ tài khoản nào tồn tại), nhưng log `log_type:auth` vẫn ghi `login_result` chính xác để module và Wazuh phân biệt được.

## 4. Đếm BOLA — `bola_suspect` (§15.9)

- Đếm gộp truy cập ở **cả `/api/orders/{id}` và `/api/orders/{id}/invoice`**, khóa theo `token_id`.
- `count` = số ID đơn hàng khác nhau **không thuộc user** (kể cả không tồn tại) mà token truy cập; kèm `owned_count`.
- Admin **bỏ qua** kiểm tra `OBJECT_AUTHZ` và **không** bị tính vào phép đếm BOLA.
