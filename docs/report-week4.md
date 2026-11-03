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
- [x] **3. Chốt với Thiện:** (a) tách tín hiệu phụ "tổng login sai" khỏi `stuffing_suspect`
  thành event riêng (sửa cả `log-format.md` + luật 100210, mô tả luật đang ghi nhầm "461 username");
  (b) KB2 khóa theo `user_id` (code) hay `token_id` (spec) — đề xuất giữ `user_id`, sửa docs.
  Ghi chú lệch spec đang nằm ở đầu `docs/behavior-module.md`.
  - [x] **Chốt 2026-11-03:** (a) event mới `login_fail_global`, đếm **toàn hệ thống** (đúng spec, bắt kiểu rải IP
    phục vụ điểm 6), chỉ cảnh báo — luật **`100211`** level 8, không active response; `stuffing_suspect`/100210 nay
    chỉ còn tín hiệu distinct username. (b) KB2 giữ `user_id` (khóa theo token thì refresh là reset bộ đếm), sửa
    docs. Sửa `behavior.py`, `logging_json.py`, `behavior-module.md`, `log-format.md`, `scenarios.md`; test mới
    `test_global_signal_counts_across_ips`. **Lab:** build lại `api` + cài lại luật (cùng đợt với điểm 12).
- [ ] **4. Tách 3 trạng thái khi kiểm thử:** Before (tắt hết, kể cả module + luật tùy chỉnh) / chỉ bật phát
  hiện / After. Tuần 3 chạy Before nhưng bật `BEHAVIOR_MODULE`.
- [ ] **5. Hiệu chỉnh ngưỡng bằng Locust khi `BEHAVIOR_MODULE=on`:** đo báo động nhầm; thêm traffic hợp lệ có
  gõ sai mật khẩu và nhiều user chung IP. Chốt ngưỡng từ số đo.
- [ ] **6. Tự demo cách lách:** KB1 chậm dưới ngưỡng / rải IP, KB2 dò chậm → module không phát hiện; chỉ ra
  control quyết định nào vẫn chặn.
- [ ] **7. After còn thiếu:** KB2 (`OBJECT_AUTHZ=on` → 404, **không phải 403**) — đã chạy, cần chụp hình;
  KB3b với `DPOP=on`; chụp cảnh báo luật 100230 (`refresh_reuse`); KB3a, KB4 trên lab cả hai trạng thái.
  - [x] Script KB3b hỗ trợ `--dpop` (nạn nhân ký proof bằng `common/dpop.py`; kẻ tấn công không khóa → 401,
    family **không** bị khai tử, nạn nhân không mất phiên). Test: `backend/tests/test_kb3b_script_dpop.py`
    (4 test, 270 pass). Chạy lab: `DPOP=on` → `python3 kb3b_refresh_reuse.py --target https://192.168.50.30
    --insecure --dpop` (Kali cần `pip install pyjwt cryptography`). Chưa chạy trên lab / chưa chụp.
- [ ] **8. Active response (Thiện):** `stuffing_suspect`/hammering → chặn IP (blocklist Nginx);
  `bola_suspect`/`refresh_reuse` → `/internal/revoke`. Ước tính từ lab: KB1 cảnh báo ngay sau 5 lần sai đầu,
  trước cả 5 lần chiếm tài khoản (lượt 6, 96, 102, 164, 441); trễ ~1,5 s ở 7,9 req/s → chặn quanh lượt 20,
  **cứu 4/5 tài khoản**. Chạy lại để xác nhận bằng số thật.
- [ ] **9. Số liệu định lượng:** lặp mỗi kịch bản × trạng thái; tỉ lệ thành công, tỉ lệ phát hiện, báo động
  nhầm, thời gian phát hiện/phản ứng, độ trễ thêm. Điểm đo đầu tiên: KB2 log → cảnh báo Wazuh ≈ 1,5 s.
- [x] **10. (Làm đầu tiên) Đưa vào repo:** `kb1_stuffing.py`, `kb2_bola.py`, `kb3b_refresh_reuse.py` →
  `attacks/`; luật 100200–100251 → `deploy/wazuh/minishop_rules.xml`. Sửa dòng in "TTL 7 ngày" trong
  `kb3b_refresh_reuse.py` (thực tế `REFRESH_TOKEN_TTL_S=86400` = 1 ngày).
  - [x] Luật: đã gộp vào `deploy/wazuh/minishop_rules.xml` (2026-11-01, nguyên văn từ server, 11 luật tuần 3:
    100200–100203, 100210, 100220, 100230, 100240–100241, 100250–100251). Báo cáo tuần 3 mô tả sai ID/level
    (ghi 100211, 100250=hammering…) — đã sửa mục IV.1 trong bản Word.
  - [x] Script: đã commit `817c950` (2026-11-01). Kali đã clone repo (2026-11-01): chạy script trong `~/DoAnCN/attacks/`, cập nhật bằng `git pull`.
  - Lưu ý luật: comment của 100203 ghi "khóa sau global_login_fail_threshold" — sai, app **không tự khóa**;
    tài khoản chỉ bị khóa qua `/internal/lock` (active response). Mô tả 100210 luôn ghi "username khác nhau"
    kể cả tín hiệu tổng (điểm 3).

## 2.1. Bổ sung 2026-11-01: KB4 (thêm sau đề cương sửa)

Đề cương sửa (`reports/DeCuong_DaSua.pdf`) chỉ có 3 dạng tấn công (KB1, KB2, KB3); KB4 mass assignment là
phần thêm theo góp ý GVHD (§16, `docs/authz.md` §16.6). Báo cáo cuối phải nói rõ KB4 được bổ sung, tránh lệch đề cương.

- [ ] **11. KB4 script + chạy lab.**
  - [x] Script `attacks/kb4_mass_assignment.py` (customer `PATCH /api/me` kèm `role:admin`, rồi chuỗi demo đọc
    đơn người khác bằng quyền admin). Chỉ dùng thư viện chuẩn. Test: `backend/tests/test_kb4_script.py`
    (4 test, chạy chính code script qua TestClient; 274 pass). Hợp đồng server đã có ở `test_authz.py` §16.6.
  - [ ] Chạy lab: Before (`PROPERTY_AUTHZ=off` → 200, lên admin) và After (`PROPERTY_AUTHZ=on` → 422). Chạy
    với `DPOP=off` (control KB4 là PROPERTY_AUTHZ, độc lập DPoP). Chụp hình.
  - [ ] KB3a đã có `attacks/kb3a_collector.py` nhưng cũng chưa chạy trên lab.
- [x] **12. Wazuh không thấy được KB4.** Luật cha 100100 chỉ nhận `log_type` `request|auth|behavior|nginx`,
  **thiếu `audit`**, nên log `role_change` (KB4) bị bỏ qua hoàn toàn; 11 luật tuần 3 cũng không có luật nào cho
  `role_change`. Cần: thêm `audit` vào regex của 100100 + luật mức cao cho `role_change` đi qua route khác
  `PATCH /api/admin/users/{id}/role` (`docs/authz.md` §16.6, line "rule Wazuh mức cao"). Phát hiện này không
  dựa vào ngưỡng nên không lách được bằng pacing — điểm mạnh nên trình bày. Kiểm bằng `wazuh-logtest` với một
  dòng audit thật trước khi restart manager; sửa cả `deploy/wazuh/minishop_rules.xml`.
  - [x] Repo (2026-11-03): `100100` thêm `audit`; rule nền **`100150`** (`log_type=audit`, level 3, cha
    `100100, 86600` vì dòng audit có `timestamp` + `event_type` → rule Suricata 86600 bắt trước, giống
    `100130`); **`100260`** (level 5) `role_change` qua `/api/admin/users/{id}/role` = ghi vết hợp lệ;
    **`100261`** (level 12, MITRE T1098) `role_change` qua route khác = leo quyền, không ngưỡng. Sửa luôn comment
    100203 (app không tự khóa). `route` là **mẫu** route (`{id}` nguyên văn) nên regex escape `\{id\}`.
    Test offline `backend/tests/test_wazuh_rules.py` (4 test: regex khớp route thật lấy từ OpenAPI của app).
  - [x] Cài lên Wazuh Server (2026-11-03, Bảo): luật chuyển thành file riêng `/var/ossec/etc/rules/minishop_rules.xml`,
    đã xóa khối minishop cũ khỏi `local_rules.xml` (`docs/lab-setup.md` §9). `wazuh-logtest` (server báo **v4.14.9**)
    với 2 dòng dưới + 1 dòng `login_fail_global`: ra đúng **100261** (level 12, T1098), **100260** (level 5),
    **100211** (level 8) → `negate="yes"` trên `<field>` chạy được. Đã `systemctl restart wazuh-manager`.

    ```json
    {"timestamp":"2026-11-03T08:00:00.000000Z","log_type":"audit","request_id":"t1","src_ip":"192.168.50.20","event_type":"role_change","actor_user_id":7,"target_user_id":7,"old_role":"customer","new_role":"admin","route":"/api/me"}
    {"timestamp":"2026-11-03T08:00:01.000000Z","log_type":"audit","request_id":"t2","src_ip":"192.168.50.20","event_type":"role_change","actor_user_id":1,"target_user_id":7,"old_role":"customer","new_role":"staff","route":"/api/admin/users/{id}/role"}
    ```

  - [ ] Còn treo: chạy KB4 thật từ Kali (Before → cảnh báo 100261; admin hạ role `trang` → 100260; After → 422,
    không có 100261), chụp hình (gộp điểm 11); KB1 thật kiểm 100210 chỉ còn tín hiệu distinct username.
  - [ ] Active response cho 100261 (thu hồi phiên của `target_user_id` qua `/internal/revoke`/`lock`): chưa làm,
    gộp vào điểm 8 cùng Thiện. Khi chạy KB4 Before trên lab, chụp cảnh báo 100261.

**Thứ tự đề xuất:** 10 → 3 → 8 → 7 + 11 + 12 → 4 + 5 + 6 → 9.

## 3. Trạng thái lab khi dừng (2026-10-31)

- App VM `.env` đang **lai**: `OBJECT_AUTHZ=on`, `TOKEN_ROTATION=on`, `DPOP=off`, `BEHAVIOR_MODULE=on`,
  `TRUST_ANY_XFF=on`, `TOKEN_IN_URL=on` — không khớp trạng thái nào trong bảng cờ; đặt lại trước khi chạy tiếp.
- Image `api` trên VM đã build từ `8a6135b` (kiểm: `grep -c _first_in_window /srv/app/behavior.py` = 4).
- Ảnh cần chụp lại cho báo cáo tuần 4: output KB2 After, dòng `bola_suspect` duy nhất, cảnh báo 100220,
  2 dòng `stuffing_suspect` của KB1.
