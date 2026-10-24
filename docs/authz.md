# Phân quyền: role, ma trận quyền, luật nghiệp vụ, KB4

Nguồn quyết định: **§16 – chốt 2026-10-24** (mở rộng sau feedback của GVHD: web phải đủ thêm/xóa/sửa/xem
và có phân role). Khi mâu thuẫn với mô tả cũ "vai trò User/Admin", file này thắng.

> Trạng thái: **backend đã code + test** (2026-10-24: `app/auth.py` `require_role` + `/auth/register`,
> `routers/products.py`, `orders.py`, `me.py`, `admin.py`; test `tests/test_authz.py`). **Frontend đã làm**
> (2026-10-24): trang Đăng ký, Hồ sơ, giỏ hàng + đặt đơn, hủy đơn, Xử lý đơn (`/staff/orders`), Quản lý sản phẩm
> (`/manage/products`), Người dùng (`/admin/users`); menu theo role. Form hồ sơ **không** có trường role — KB4 khai
> thác bằng curl/Burp, không qua giao diện.

## 16.1 Role

| Role | Là ai | Phạm vi dữ liệu | Tạo bằng |
|---|---|---|---|
| `customer` | Khách mua hàng | Dữ liệu **của chính mình** | Trang đăng ký, seed |
| `staff` | Nhân viên xử lý đơn | **Đơn hàng** của mọi người | Seed, admin nâng quyền |
| `manager` | Quản lý cửa hàng | Đơn hàng + **sản phẩm** | Seed, admin nâng quyền |
| `admin` | Quản trị hệ thống | Toàn bộ + **tài khoản, role** | Seed, admin nâng quyền |

- Role phẳng (không kế thừa ngầm); mỗi route liệt kê **tường minh** các role được phép.
- Role cũ `user` đổi thành `customer` (sửa `CHECK` trong `models.py` + seed).

## 16.2 Cách kiểm quyền (khi nhận một request)

1. **Xác thực** (`get_current_user`): token hợp lệ, chưa thu hồi, user còn tồn tại → 401 nếu sai.
2. **Quyền chức năng** (function-level): dependency `require_role(...)` gắn trên từng route,
   **deny-by-default** (route không khai báo role nào → chỉ dành cho user đã đăng nhập, hoặc công khai nếu
   ghi rõ). Sai role → **403** (endpoint tồn tại không phải bí mật).
3. **Quyền đối tượng** (object-level): so chủ sở hữu trong handler. Sai → **404** để không lộ đối tượng có
   tồn tại (giữ nguyên §15.9).
4. **Quyền thuộc tính** (property-level): schema Pydantic chỉ nhận đúng các trường được phép sửa (KB4).

**Role KHÔNG nằm trong JWT.** Mỗi request đọc role từ DB qua `get_current_user` (đã có sẵn truy vấn này,
không tốn thêm). Hệ quả: hạ quyền/khóa có hiệu lực **ngay request kế tiếp**; nếu role nằm trong JWT thì
attacker leo quyền giữ quyền tới khi token hết hạn, còn bị hạ quyền thì token cũ vẫn mang role cũ.

## 16.3 Ma trận quyền và endpoint

| Endpoint | Công khai | customer | staff | manager | admin | Ghi chú |
|---|---|---|---|---|---|---|
| `POST /auth/register` | ✓ | | | | | Luôn tạo `customer` (§16.4) |
| `GET /api/products` | ✓ | ✓ | ✓ | ✓ | ✓ | Chỉ sản phẩm `is_active` |
| `POST /api/products` | | | | ✓ | ✓ | |
| `PUT /api/products/{id}` | | | | ✓ | ✓ | |
| `DELETE /api/products/{id}` | | | | ✓ | ✓ | **Soft delete** (`is_active=false`) |
| `GET /api/me`, `GET /api/me/orders` | | ✓ | ✓ | ✓ | ✓ | Như cũ |
| `PATCH /api/me` | | ✓ | ✓ | ✓ | ✓ | **KB4** – theo cờ `PROPERTY_AUTHZ` |
| `POST /api/orders` | | ✓ | | | | Đặt đơn (§16.5) |
| `POST /api/orders/{id}/cancel` | | ✓ | | | | Chỉ chủ đơn, chỉ khi `pending`; **kiểm chủ ở cả hai trạng thái** |
| `GET /api/orders` | | | ✓ | ✓ | ✓ | Danh sách mọi đơn, lọc theo `status` |
| `GET /api/orders/{id}` | | ✓ | ✓ | ✓ | ✓ | `OBJECT_AUTHZ=on`: chủ đơn **hoặc** staff/manager/admin (KB2) |
| `GET /api/orders/{id}/invoice` | | ✓ | ✓ | ✓ | ✓ | **Cố ý không kiểm quyền ở cả hai trạng thái** (KB2 variant, như cũ) |
| `PATCH /api/orders/{id}/status` | | | ✓ | ✓ | ✓ | Chỉ đi tiến (§16.5) |
| `GET /api/admin/users` | | | | | ✓ | |
| `PATCH /api/admin/users/{id}/role` | | | | | ✓ | Đường **hợp lệ duy nhất** để đổi role |

Lỗ hổng cố ý chỉ nằm ở 3 chỗ đã biết: `GET /api/orders/{id}` (KB2, theo cờ), `/invoice` (KB2 variant),
`PATCH /api/me` (KB4, theo cờ). Mọi kiểm tra khác **đúng ở cả hai trạng thái** để kịch bản gọn, không lẫn.

## 16.4 Đăng ký

- Body chỉ nhận `username`, `password`, `full_name`, `email`; `extra="forbid"` → trường lạ trả 422.
  **Nghiêm ở cả Before lẫn After** (mass assignment chỉ để ở `PATCH /api/me`).
- Server ép `role="customer"`, `is_weak=false`. Mật khẩu tối thiểu 8 ký tự, băm Argon2 như login.
- Trả `201` với thông tin cơ bản; **không tự đăng nhập** (frontend chuyển sang trang login).
- Ghi log auth `action: "register"` khi thành công (`docs/log-format.md`). Trùng username/email → **409** với cùng
  một thông báo cho cả hai trường.

## 16.5 Luật nghiệp vụ

- **Đặt đơn**: client chỉ gửi danh sách `{product_id, quantity}` + `shipping_address`. **Đơn giá và tổng
  tiền do server lấy từ DB**, không bao giờ nhận giá từ client. `quantity` trong 1–100; sản phẩm phải
  `is_active`.
- **Hủy đơn** (customer): đơn của mình, trạng thái `pending` → `cancelled`.
- **Đổi trạng thái** (staff trở lên): chỉ `pending → paid → shipped`; `cancelled`/`shipped` là trạng thái
  cuối, không đổi nữa. Sai luồng → 409.
- **Xóa sản phẩm**: soft delete, vì `order_items` tham chiếu `products` (xóa thật làm gãy khóa ngoại và
  hỏng hóa đơn cũ).
- **Admin đổi role**: không tự đổi role của chính mình; không hạ quyền admin cuối cùng.

## 16.6 KB4 – Mass assignment ở `PATCH /api/me` (OWASP API3:2023)

| | Before (`PROPERTY_AUTHZ=off`) | After (`PROPERTY_AUTHZ=on`) |
|---|---|---|
| Schema | Nhận mọi trường khớp cột `User` (trừ `id`, `password_hash`) | Chỉ `full_name`, `email`; `extra="forbid"` |
| Kết quả `{"full_name":"x","role":"admin"}` | 200, **customer thành admin** | 422 |

- Code Before đánh dấu `# INTENTIONAL-VULN (Before)`.
- **Control là deterministic** (whitelist trường), không phải ngưỡng → thuộc lõi phòng thủ cùng
  `OBJECT_AUTHZ`, `TOKEN_ROTATION`, `DPOP`.
- Before vẫn **không** cho sửa `id`, `password_hash`; giá trị role sai CHECK (ví dụ `"root"`) → 409.
- **Phát hiện**: mỗi lần role đổi, app ghi `log_type: "audit"`, `event_type: "role_change"` (người làm, người bị
  đổi, role cũ/mới, `route` gây ra — `docs/log-format.md`). Role đổi qua route khác `PATCH /api/admin/users/{id}/role` là bất thường chắc chắn → rule Wazuh
  mức cao. Không phụ thuộc ngưỡng nên **không lách được bằng pacing** (khác KB1/KB2).
- **Chuỗi demo**: customer leo thành admin → `GET /api/orders/{id}` đọc mọi đơn kể cả khi
  `OBJECT_AUTHZ=on` (vì admin được phép) → cho thấy các control phải bật **cùng nhau**.

## 16.7 Giới hạn đã biết (đưa vào báo cáo)

- **Dò tài khoản qua đăng ký**: username/email phải duy nhất nên "đã tồn tại" là thông tin lộ ra. Giảm
  thiểu bằng rate limit Nginx sẵn có + log `register` cho Wazuh thấy một IP thử hàng loạt; không loại bỏ hẳn.
- **Nhiều tài khoản né ngưỡng theo tài khoản** (Sybil): attacker đăng ký N tài khoản, mỗi tài khoản dò BOLA
  dưới ngưỡng `bola_suspect`. Tự demo; thiệt hại vẫn = 0 khi `OBJECT_AUTHZ=on`.

## 16.8 Ảnh hưởng tới phần khác (báo Thiện)

- **Seed** (`docs/seed-data.md`, **đã sửa**): đổi `user` → `customer`; thêm **2 `staff` + 1 `manager`** (giữ
  1 `admin`); sản phẩm thêm `is_active`; sinh thêm `locust/staff_users.csv`. **DB cũ phải chạy `seed --reset`.**
- **`.env`**: thêm cờ `PROPERTY_AUTHZ=off` (Before) — thiếu thì app không khởi động.
- **Locust**: traffic hợp lệ nay có thao tác ghi (đặt/hủy đơn, staff đổi trạng thái) → **đo lại baseline**
  trước khi chốt ngưỡng.
- **Wazuh**: rule cho `role_change` (KB4) và `register`.
- **Module hành vi (`bola_suspect`)**: staff/manager/admin mở chi tiết nhiều đơn của người khác ở trang Xử lý đơn
  là **hợp lệ** (gọi `GET /api/orders/{id}`). Khi đếm "đơn không thuộc user", phải **loại các role xử lý đơn**
  (`ORDER_STAFF_ROLES` trong `models.py`), nếu không sẽ báo động giả.
- **Log** (`docs/log-format.md`): thêm action `register` và sự kiện `role_change`.
