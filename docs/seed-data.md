# Dữ liệu mẫu (`backend/scripts/seed.py`)

Nguồn quyết định: CLAUDE.md §12, §15.10.

- `random.seed(2026)` để dữ liệu tái lập được.
- 20 user hợp lệ (mật khẩu mạnh) + 5 user mật khẩu yếu (dễ đoán) cho KB1; 1 admin. Mọi mật khẩu băm Argon2.
- **Từ §16 (2026-10-24)**: 25 user trên có role `customer` (thay `user`); thêm **2 `staff` (`staff1`,
  `staff2`) + 1 `manager` (`manager`)**, mật khẩu mạnh; giữ **1 `admin`** → tổng 29 user. Đơn hàng chỉ thuộc
  25 customer. Vai trò: `docs/authz.md` §16.1.
- 50 sản phẩm (từ §16 có cột `is_active`, seed đặt tất cả `true`).
- Đơn hàng: ID **số nguyên tăng dần** (KHÔNG dùng UUID, vì KB2 cần dò được ID); mỗi user 3–15 đơn, tổng khoảng 200. ID đan xen giữa các user (không gom theo user) để KB2 phải dò thật.
- Cùng script sinh `attacks/kb1_combos.txt` (500 dòng `username:password`): ~480 cặp không khớp (phần lớn là username không tồn tại), 15 cặp đúng username sai mật khẩu, 5 cặp đúng hoàn toàn (5 user yếu). File này **gitignore**, chỉ commit `seed.py` để sinh lại (seed 2026).
- Ghi mật khẩu rõ của 20 customer mạnh vào `locust/users.csv` (chỉ dùng trong lab) để Locust đăng nhập; file này cũng **gitignore**.
  Staff/manager/admin **không** vào file này (Locust chỉ đóng vai khách mua hàng, tránh lệch baseline).
- Ghi `locust/staff_users.csv` (`username,password,role`) cho `staff1`, `staff2`, `manager`, `admin`: để đăng nhập thử
  web theo role; **gitignore**.
- Tạo bảng bằng `Base.metadata.create_all` (không dùng Alembic trong phạm vi đồ án) (§15.10).
- `--reset` **xóa hẳn bảng (DROP) rồi tạo lại** theo `models.py`, không chỉ TRUNCATE: `create_all` không sửa bảng
  đã có, nên đổi schema (như §16) chỉ có hiệu lực sau `--reset`. **DB tạo trước §16 bắt buộc chạy
  `python -m scripts.seed --reset`**, nếu không bảng `users` vẫn giữ CHECK `role IN ('user','admin')` và thiếu
  `products.is_active`.
