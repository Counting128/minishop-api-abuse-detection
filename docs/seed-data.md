# Dữ liệu mẫu (`backend/scripts/seed.py`)

Nguồn quyết định: CLAUDE.md §12, §15.10.

- `random.seed(2026)` để dữ liệu tái lập được.
- 20 user hợp lệ (mật khẩu mạnh) + 5 user mật khẩu yếu (dễ đoán) cho KB1; 1 admin. Mọi mật khẩu băm Argon2.
- 50 sản phẩm.
- Đơn hàng: ID **số nguyên tăng dần** (KHÔNG dùng UUID, vì KB2 cần dò được ID); mỗi user 3–15 đơn, tổng khoảng 200. ID đan xen giữa các user (không gom theo user) để KB2 phải dò thật.
- Cùng script sinh `attacks/kb1_combos.txt` (500 dòng `username:password`): ~480 cặp không khớp (phần lớn là username không tồn tại), 15 cặp đúng username sai mật khẩu, 5 cặp đúng hoàn toàn (5 user yếu). File này **gitignore**, chỉ commit `seed.py` để sinh lại (seed 2026).
- Ghi mật khẩu rõ của user hợp lệ vào `locust/users.csv` (chỉ dùng trong lab) để Locust đăng nhập; file này cũng **gitignore**.
- Tạo bảng bằng `Base.metadata.create_all` (không dùng Alembic trong phạm vi đồ án) (§15.10).
