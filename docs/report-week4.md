# Báo cáo tuần 4

> **Đây là báo cáo sống của tuần 4.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Đầu tuần file này là **kế hoạch**; cập nhật dần trạng thái từng mục trong tuần. Bắt đầu: **2026-11-02**.

## 1. Mục tiêu tuần

Hoàn tất phần cài đặt: chạy After cho mọi kịch bản, active response, hiệu chỉnh ngưỡng bằng số đo, tự demo
cách lách tầng phát hiện và có số liệu định lượng Before/After. Danh sách 10 điểm dưới đây khớp với **mục VII**
của báo cáo Word tuần 3 (`reports/Tuan3/BaoCao_DACN_Tuan3.docx`, không commit).

**Trạng thái xuất phát (cuối tuần 3, 2026-10-31):** phần web xong (rotation, DPoP, role/CRUD, KB3a, KB4);
`behavior.py` của Thiện đã vào repo (`f226d58`) và đã sửa lỗi ở `8a6135b`; 266 test backend pass.
Thiện đã có 3 script tấn công trên Kali (`~/attacks`) và luật Wazuh 100200–100251 trên Wazuh Server —
**cả hai chưa có trong repo**.

## 2. Mười điểm từ tuần 3

- [x] **1. KB2 không được đếm ở After / ID không tồn tại** — sửa ở `8a6135b` (đếm trước kiểm quyền/tồn tại,
  gộp `/{id}` + `/invoice`). Lab 2026-10-31: `OBJECT_AUTHZ=on`, 19 đơn lạ → 404 nhưng vẫn có đúng 1 dòng
  `bola_suspect` (`count:5`), luật 100220 `firedtimes:1`.
- [x] **2. Log behavior lặp** (935 cảnh báo/1 lần KB1) — phát tối đa 1 lần mỗi cửa sổ cho mỗi khóa. Lab:
  KB1 ra đúng 2 dòng (`600s/5` và `60s/50`), KB2 ra 1 dòng.
- [ ] **3. Chốt với Thiện (chưa tự đổi):** (a) tách tín hiệu phụ "tổng login sai" khỏi `stuffing_suspect`
  thành event riêng (sửa cả `log-format.md` + luật 100210, mô tả luật đang ghi nhầm "461 username");
  (b) KB2 khóa theo `user_id` (code) hay `token_id` (spec) — đề xuất giữ `user_id`, sửa docs.
  Ghi chú lệch spec đang nằm ở đầu `docs/behavior-module.md`.
- [ ] **4. Tách 3 trạng thái khi kiểm thử:** Before (tắt hết, kể cả module + luật tùy chỉnh) / chỉ bật phát
  hiện / After. Tuần 3 chạy Before nhưng bật `BEHAVIOR_MODULE`.
- [ ] **5. Hiệu chỉnh ngưỡng bằng Locust khi `BEHAVIOR_MODULE=on`:** đo báo động nhầm; thêm traffic hợp lệ có
  gõ sai mật khẩu và nhiều user chung IP. Chốt ngưỡng từ số đo.
- [ ] **6. Tự demo cách lách:** KB1 chậm dưới ngưỡng / rải IP, KB2 dò chậm → module không phát hiện; chỉ ra
  control quyết định nào vẫn chặn.
- [ ] **7. After còn thiếu:** KB2 (`OBJECT_AUTHZ=on` → 404, **không phải 403**) — đã chạy, cần chụp hình;
  KB3b với `DPOP=on`; chụp cảnh báo luật 100230 (`refresh_reuse`); KB3a, KB4 trên lab cả hai trạng thái.
- [ ] **8. Active response (Thiện):** `stuffing_suspect`/hammering → chặn IP (blocklist Nginx);
  `bola_suspect`/`refresh_reuse` → `/internal/revoke`. Ước tính từ lab: KB1 cảnh báo ngay sau 5 lần sai đầu,
  trước cả 5 lần chiếm tài khoản (lượt 6, 96, 102, 164, 441); trễ ~1,5 s ở 7,9 req/s → chặn quanh lượt 20,
  **cứu 4/5 tài khoản**. Chạy lại để xác nhận bằng số thật.
- [ ] **9. Số liệu định lượng:** lặp mỗi kịch bản × trạng thái; tỉ lệ thành công, tỉ lệ phát hiện, báo động
  nhầm, thời gian phát hiện/phản ứng, độ trễ thêm. Điểm đo đầu tiên: KB2 log → cảnh báo Wazuh ≈ 1,5 s.
- [ ] **10. (Làm đầu tiên) Đưa vào repo:** `kb1_stuffing.py`, `kb2_bola.py`, `kb3b_refresh_reuse.py` →
  `attacks/`; luật 100200–100251 → `deploy/wazuh/minishop_rules.xml`. Sửa dòng in "TTL 7 ngày" trong
  `kb3b_refresh_reuse.py` (thực tế `REFRESH_TOKEN_TTL_S=86400` = 1 ngày).

**Thứ tự đề xuất:** 10 → 3 → 8 → 7 → 4 + 5 + 6 → 9.

## 3. Trạng thái lab khi dừng (2026-10-31)

- App VM `.env` đang **lai**: `OBJECT_AUTHZ=on`, `TOKEN_ROTATION=on`, `DPOP=off`, `BEHAVIOR_MODULE=on`,
  `TRUST_ANY_XFF=on`, `TOKEN_IN_URL=on` — không khớp trạng thái nào trong bảng cờ; đặt lại trước khi chạy tiếp.
- Image `api` trên VM đã build từ `8a6135b` (kiểm: `grep -c _first_in_window /srv/app/behavior.py` = 4).
- Ảnh cần chụp lại cho báo cáo tuần 4: output KB2 After, dòng `bola_suspect` duy nhất, cảnh báo 100220,
  2 dòng `stuffing_suspect` của KB1.
