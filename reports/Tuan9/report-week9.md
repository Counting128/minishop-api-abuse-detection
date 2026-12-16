# Báo cáo tuần 9

> **Đây là báo cáo sống của tuần 9.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi xong. Việc đã xong giữ
> lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Tuần 9 bắt đầu sau tuần 8 (`report-week8.md`). Bản đầu viết ngày 2026-12-11. Minh chứng (ảnh, log, clip) để ở
> `reports/Tuan9/` và `reports/Video/`.
>
> **Quy ước ngày:** file này ghi ngày để theo dõi tiến độ. Báo cáo gửi cô (docx/pdf) và video **không ghi ngày**.

## 1. Mục tiêu tuần

1. **Quay lại toàn bộ video demo bằng Burp** theo góp ý của cô (§3). Cả bộ cùng một phong cách: Burp làm rõ
   request tấn công, script chạy đủ số liệu, Wazuh Dashboard cho thấy cảnh báo và phản ứng.
2. **Cập nhật báo cáo cuối kỳ** cho khớp code mới: KB3a bấm ×, khóa tài khoản trả 423, admin mở khóa, luật 100270,
   demo bằng Burp (§4).
3. Các việc còn lại từ kế hoạch tuần 8 (§2).

## 2. Kế hoạch

| # | Việc | Nguồn | Trạng thái |
| --- | --- | --- | --- |
| T1 | Commit phần code sửa ngày 6–7/12 (mở khóa, 423, 100270, KB3a bấm ×, `burp_dpop.py`) | Thread xử lý nhận xét của cô | [x] (commit `aafdbdc`) |
| T2 | Rebuild lab: `up -d --build` api + frontend, chép `minishop_rules.xml` lên Wazuh, restart manager | Như trên | [x] Lab đã chạy code mới: clip 15–16/12 có 423, trang Quản lý user, 100212, 100221, 100270 |
| T3 | Quay 5 KB + phần token/DPoP bằng Burp (§3) | Góp ý GVHD | Đang làm: 7/10 clip KB dùng được, KB4 Before thiếu cảnh Wazuh; còn KB3a ×2, KB3b After, KB4 After, token/DPoP (§3.10) |
| T4 | Chụp lại/chụp thêm ảnh cho báo cáo cuối kỳ trong lúc quay (§4) | Đối chiếu báo cáo cuối kỳ | Ảnh 423, Quản lý user + lý do khóa, 100270 cắt được từ clip KB1/KB2 After; còn Hình 5.9, 5.10, 5.15 (§3.10) |
| T5 | Sửa chữ báo cáo cuối kỳ: 3.9, 3.10, 4.3, 5.2, 6.2 + Hình 2.6 | Như trên | [ ] |
| T6 | Sửa luật 100203: đổi mô tả "quá nhiều lần login sai", gộp cảnh báo theo tần suất (~26 cảnh báo/lượt KB2) | Báo cáo tuần 8, mục V | Code xong (100203 level 5 + 100205 gộp), chờ cài lab |
| T7 | Luật tương quan KB1 "đăng nhập thành công từ IP đã bị gắn cờ" (nếu kịp, không thì ghi vào giới hạn) | Báo cáo tuần 8, mục V | Code xong bằng sự kiện app `stuffing_compromise` + 100212 khóa tài khoản (§5); đã chạy trên lab (clip KB1 After) |
| T8 | Giải thích vì sao `/auth/refresh` After nhanh hơn Before | `KetQua_BeforeAfter.md` §6 | [ ] |
| T9 | Viết lại script thuyết minh theo mốc thời gian của clip mới | Sau T3 | [ ] |
| T10 | Slide final (lấy lại phần dùng được từ slide tuần 8) | Sau T3 | [ ] |
| T11 | Luật "đã lộ" theo nhận xét của cô: KB1 100212, KB2 100221, KB3a 100232 (gói A, §5) | Nhận xét GVHD | 100212, 100221 đã nổ trên lab và có trong clip; 100232 chờ quay KB3a After |

## 3. Kịch bản quay video demo lab

### 3.1. Chuẩn bị trước khi quay

1. Code đã commit (T1) và lab đã rebuild (T2). Kiểm trên Dashboard có luật 100270 (Rules → tìm `100270`).
2. Snapshot VM ở trạng thái sạch, lỡ tay thì quay lại nhanh.
3. **Burp trên Kali:** Proxy nghe `127.0.0.1:8080`; trình duyệt nạn nhân và trình duyệt kẻ tấn công đi qua Burp. Cài
   CA của Burp vào trình duyệt để xem được HTTPS.
4. **Reset giữa các lượt:** xóa block IP còn treo (`active-responses.log` có `ADD` mà chưa `REMOVE`), mở khóa tài
   khoản bị khóa, `seed.py` lại nếu role/đơn hàng đã bị đổi.
5. Đổi trạng thái bằng cờ trong `.env` rồi `up -d` lại api (KB3a giờ dùng cờ `DPOP`; đổi `DPOP` chỉ cần `up -d`
   lại api, không phải restart Nginx).
6. Lệnh script chạy từ Kali trong thư mục repo:
   `python3 attacks/kbX_....py --target https://192.168.50.30 --insecure`, thêm `--dpop` ở After.
7. **Proof DPoP cho Burp (khi `DPOP=on`):** chạy `attacks/burp_dpop.py` cho đúng method + URL (+ `--token` để có
   `ath`), dán header `DPoP:` vào Repeater. Proof chỉ dùng **một lần** và sống khoảng 60 s, nên sinh lại trước
   mỗi lần Send (xem `python3 attacks/burp_dpop.py --help` để biết đúng tham số).

**Cấu trúc chung mỗi clip** (cô dễ theo):

1. **Mở đầu:** dòng chữ "KBx – tên – Before/After" + `grep` các cờ liên quan trong `.env`.
2. **Request sạch trong Burp:** cho thấy cấu trúc request trước khi tấn công.
3. **Tấn công:** Burp thao tác tay (điểm nhấn), script chạy đủ số liệu.
4. **Kết quả:** Before thành công. After bị chặn + Dashboard lọc đúng rule id + log active response.

Mỗi KB quay **2 clip riêng** (Before, After). Tên file: `KB1_Before.mp4`, `KB1_After.mp4`, …

### 3.2. KB1 – Credential stuffing (điểm nhấn: X-Forwarded-For)

| Cảnh | Before (`TRUST_ANY_XFF=on`, `BEHAVIOR_MODULE=off`) | After (`TRUST_ANY_XFF=off`, `BEHAVIOR_MODULE=on`) |
| --- | --- | --- |
| Burp | Repeater: `POST /auth/login` kèm `X-Forwarded-For: 1.2.3.4`, Send vài lần đổi IP (1.2.3.5, …). Mở log/Discover: `srcip` là IP giả | Gửi lại đúng request đó: log ghi **IP thật của Kali**, IP trong XFF bị bỏ |
| (tùy chọn) Intruder | Pitchfork: payload 1 = IP trong XFF, payload 2 = cặp tài khoản; cột Status không có 403 | Không cần |
| Script | `kb1_stuffing.py` → **5 tài khoản bị chiếm**, không IP nào bị chặn | `kb1_stuffing.py --dpop` → chỉ vào chỗ chuyển sang **403** (khoảng request 16) |
| Wazuh | Không có `stuffing_suspect` | Cảnh báo **100210**, `active-responses.log` có `ADD`; `curl -k https://192.168.50.30/health` từ Kali trả 403 |

Lời thoại ý chính: "Before tin XFF nên mỗi request như đến từ một IP khác, không ai bị chặn. After chỉ dùng IP thật
của kết nối; sau 8 username không tồn tại từ một IP, module phát `stuffing_suspect`, Wazuh chặn IP cùng giây. Vẫn
mất 1 tài khoản nằm trước ngưỡng, đây là giới hạn của phát hiện theo ngưỡng."

Ảnh báo cáo lấy từ clip: Hình 5.1, 5.2, 5.3, 5.5 (có thể chụp lại cho đồng bộ, không bắt buộc).

### 3.3. KB2 – BOLA (điểm nhấn: recon + khóa/mở khóa)

| Cảnh | Before (`OBJECT_AUTHZ=off`, `BEHAVIOR_MODULE=off`) | After (`OBJECT_AUTHZ=on`, `BEHAVIOR_MODULE=on`, `DPOP=on`) |
| --- | --- | --- |
| Recon | Đăng nhập user `trang` qua trình duyệt, Burp HTTP history bắt `GET /api/orders/{id}` của chính mình | Như Before |
| Burp | Repeater đổi `{id}` sang đơn người khác → **200**, thấy tên, địa chỉ, tổng tiền | Đổi `{id}` + sinh proof mới cho đúng URL → **404**. **Không** dùng lại proof cũ: sẽ ra 401 do DPoP, nhìn sai bản chất |
| Script | `kb2_bola.py` → đọc **20/20** đơn lạ | `kb2_bola.py --dpop` → đơn lạ 404, vượt ngưỡng `bola_suspect` (5 đơn lạ) |
| Wazuh | Không cảnh báo | **100220**, tài khoản bị khóa (log active response) |
| Phần mới | – | `trang` đăng nhập đúng mật khẩu → **423** "…liên hệ CSKH…" (Burp + màn hình đăng nhập). Admin vào **Quản lý user** → cột Trạng thái "Đang bị khóa" → **Mở khóa**. Dashboard có **100270**. `trang` đăng nhập lại được, token cũ vẫn chết |
| Cuối cảnh | – | `/api/orders/{id}/invoice` vẫn trả 200 cho đơn lạ: endpoint cố ý chưa sửa, minh họa phải kiểm quyền ở mọi endpoint |

Ảnh báo cáo: Hình 5.6, 5.7, 5.8 (giữ nguyên được) + **3 ảnh mới**: màn hình 423, trang Quản lý user có nút Mở khóa,
cảnh báo 100270.

### 3.4. KB3a – Trộm & phát lại access token qua quảng cáo độc hại (điểm nhấn: bấm × mở tab, Burp thấy token trên `?t=`)

Chuẩn bị: Kali chạy `kb3a_collector.py` (cổng 8443, có `--cert/--key`); máy nạn nhân tin cert đó. Trình duyệt nạn
nhân đi qua Burp. Nạn nhân ĐÃ đăng nhập (TK2) để SPA có access token trong bộ nhớ.

| Cảnh | Before (`DPOP=off`) | After (`DPOP=on`) |
| --- | --- | --- |
| Nạn nhân | Mở `https://192.168.50.30/products?kb3a=1` → trang sản phẩm thật bật pop-up quảng cáo | Mở lại đúng link |
| Trộm token | SDK quảng cáo độc hại (nhúng trong SPA) hook `fetch`, lấy access token từ header `Authorization` | Như Before (vẫn lấy được chuỗi token) |
| Bấm × | Mở TAB MỚI sang Kali: `GET /uu-dai?t=<token>`; nạn nhân vẫn ở lại shop | Như Before |
| Burp | HTTP history: request điều hướng sang Kali có **`?t=<access token TK2>`** ngay trên URL | Như Before (token vẫn lọt ra — nhưng xem dòng dưới) |
| Phát lại | Repeater `GET /api/me` + `Authorization: Bearer <token>` → **200**, hồ sơ TK2. Terminal collector cũng in token + replay 200 | Phát lại Bearer → **401** (token gắn khóa, kẻ tấn công không ký nổi proof). Collector in replay 401 |

Lời thoại: "Quảng cáo độc hại chạy ngay trong trang shop nên dù token chỉ nằm trong bộ nhớ, nó vẫn hook `fetch`
lấy được; bấm × là mở tab mang token sang máy kẻ tấn công. Before token là Bearer nên phát lại được. After token
gắn với khóa không xuất được của trình duyệt (DPoP): kẻ tấn công có chuỗi token nhưng không có khóa để ký, phát
lại 401 — token bị trộm thành vô dụng, và lần phát lại đó sinh cảnh báo 100232 (`access_key_mismatch`). Before thì
phát lại thành công và không có tín hiệu nào: đây là giới hạn đã nêu, lớp chặn thật là control DPoP."

Ảnh báo cáo: **chụp lại Hình 5.9** (Burp: request `?t=` sang Kali + pop-up trên trang sản phẩm) và **Hình 5.10**
(After: phát lại Bearer trả 401 trong Repeater + terminal collector).

### 3.5. KB3b – Dùng lại refresh token (điểm nhấn: bắt request rồi thay token)

| Cảnh | Before (`TOKEN_ROTATION=off`, `DPOP=off`) | Chỉ rotation (tùy chọn, `TOKEN_ROTATION=on`, `DPOP=off`) | After (`TOKEN_ROTATION=on`, `DPOP=on`) |
| --- | --- | --- | --- |
| Burp | Nạn nhân dùng web; HTTP history bắt `POST /auth/refresh`, copy cookie refresh | Như Before | Như Before |
| Kẻ tấn công | Repeater gửi `POST /auth/refresh` kèm cookie của nạn nhân → **200**, có access token mới | Gửi cookie đã dùng → **401**, cả family bị khai tử, nạn nhân cũng bị đăng xuất; cảnh báo 100230 | Gửi cookie + proof ký bằng **khóa của kẻ tấn công** (`burp_dpop.py`) → **401** ngay ở bước kiểm DPoP (`jkt` không khớp) |
| Nạn nhân | – | Mất phiên | **Vẫn giữ phiên**, dùng tiếp bình thường |
| Wazuh | Không cảnh báo | 100230 | **100231** (chỉ cảnh báo, không gắn phản ứng) |

Ảnh báo cáo: Hình 5.11–5.13, 5.20 giữ nguyên được.

### 3.6. KB4 – Mass assignment (điểm nhấn: Burp thêm trường vào body)

| Cảnh | Before (`PROPERTY_AUTHZ=off`) | After (`PROPERTY_AUTHZ=on`, `DPOP=on`) |
| --- | --- | --- |
| Burp | Customer sửa hồ sơ trên web, Intercept bắt `PATCH /api/me`, thêm `"role": "admin"` vào body rồi Forward | Như Before, kèm proof cho đúng `PATCH /api/me` (kẻ tấn công dùng chính tài khoản mình nên có khóa) |
| Kết quả | **200**, role thành admin; `GET /api/orders/{id}` đọc được đơn người khác dù `OBJECT_AUTHZ=on` | **422**, trường `role` bị từ chối, role giữ customer |
| Wazuh | **100261** nổ, `LOCK` tài khoản cùng giây | **100262** (chỉ cảnh báo) |
| Phần mới | Đăng nhập lại đúng mật khẩu → **423** "liên hệ CSKH" (trước đây là 401) | – |

Ảnh báo cáo: **chụp lại Hình 5.15** (423 thay cho 401, sửa cả chú thích). Hình 5.14, 5.16 giữ nguyên được.

### 3.7. Phần "token chứa gì + DPoP" (theo gợi ý của cô: chiếu code)

Thứ tự chiếu: token Before → token After → proof DPoP → code server kiểm → cảnh KB3b After bị 401.

1. **Access token:** dán token vào tab JSON Web Token của Burp (hoặc jwt.io).
   - Before: chỉ có `sub`, `jti`, `iat`, `exp`; **không chứa role** (role đọc từ DB mỗi request, nên KB4 có tác
     dụng ngay).
   - After: thêm `cnf: {"jkt": "..."}`, dấu vân tay khóa công khai của trình duyệt.
   - Code: `backend/app/security.py` dòng 114–123 (`issue_access_token`).
2. **DPoP proof** (header `DPoP` trong Burp): header có `typ: dpop+jwt`, `jwk`; claims có `htm`, `htu`, `iat`,
   `jti`, `ath`.
   - Code trình duyệt: `frontend/src/api/dpop.ts` dòng 45 (khóa `extractable=false`), 63–87 (`makeProof`).
   - Code server: `backend/app/dpop.py` hàm `verify_proof` từ dòng 65; dòng 103 (htm/htu), 108 (iat 60 s), 112
     (ath), 120 (jti chống phát lại).
3. **Refresh token:** cookie chỉ là chuỗi ngẫu nhiên. Server lưu hash kèm `user_id`, `family_id`, `jkt` (có thể
   chiếu `HGETALL` trong Redis).
   - Code: `security.py` dòng 167–180 (`create_refresh_token`); `auth.py` dòng 270–296 (`refresh_key_mismatch`,
     `refresh_reuse`) và 362–365 (kiểm `cnf.jkt`).

> Số dòng lấy theo code ngày 5/12. Sau khi commit, mở lại file kiểm số dòng trước khi chụp.

### 3.8. Thứ tự quay gợi ý

1. Phần token/DPoP (chụp màn hình code, không cần lab).
2. KB3a (cần cả trình duyệt nạn nhân + collector, dựng một lần quay luôn Before/After).
3. KB1 → KB2 → KB4 (cần reset block IP / mở khóa giữa các clip).
4. KB3b (cuối cùng, vì phải đổi `TOKEN_ROTATION` và `DPOP` qua ba trạng thái).

### 3.9. Checklist sau khi quay

- [ ] 10 clip KB (5 KB × Before/After) + clip token/DPoP trong `reports/Video/` (đang có 6 clip chính + 1 clip trung gian KB3b, xem §3.10; còn KB3a B/A, KB3b After, KB4 After, token/DPoP)
- [ ] Mỗi clip thấy rõ cờ `.env`, request trong Burp, kết quả, rule id trên Dashboard
- [ ] Dashboard ghi chú "UTC+7" khi đặt cạnh `active-responses.log` (UTC)
- [ ] Đã chụp 6 ảnh cho báo cáo (§4)

### 3.10. Rà các clip đã quay (2026-12-16)

Clip nằm ở `reports/Video/New/` (`*_edit.mp4`, 1920×1128). Clip cũ (kịch bản trước Burp, KB3a kiểu Referer) dời sang
`reports/Video/Old/`, không dùng nữa. Đã xem bằng cách trích khung hình theo từng đoạn 5 s.

| Clip | Ngày quay | Dài | Có gì | Đánh giá |
| --- | --- | --- | --- | --- |
| `KB1_Before` | 11/12 | 1:02 | `.env` (`TRUST_ANY_XFF=on`, `BEHAVIOR_MODULE=off`); Repeater `/auth/login` với XFF 1.2.3.4 / 1.2.3.5, `app.json` ghi `src_ip` giả; `kb1_stuffing.py` chiếm **5 tài khoản** (trang, vy, bao, yen, tuan); Dashboard lọc 100210 không có kết quả | Đủ |
| `KB1_After` | 15/12 | 1:55 | `.env` After; Burp gửi XFF 1.2.3.5 nhưng `app.json` ghi IP thật 192.168.50.10; `kb1_stuffing.py --dpop` chiếm 1 tài khoản (trang, request 6), sau đó chuyển sang **403** (từ `[50/500]` đến hết đều 403), kết thúc 1/499; Dashboard có **100210**, **100212** (12), 100202, 100200; trang Quản lý user hiện trang "Đang bị khóa · Tài khoản bị chiếm (credential stuffing) · luật 100212 · đến khi admin mở khóa"; trang đăng nhập nhận thông báo 423 "liên hệ CSKH"; admin bấm Mở khóa (hộp xác nhận) | Đủ, có cả phần mới §5. Đoạn chạy `curl /health` chỉ thấy gõ lệnh, không rõ kết quả 403 trên màn hình |
| `KB2_Before` | 11/12 | 0:59 | `.env` (`OBJECT_AUTHZ=off`, `BEHAVIOR_MODULE=off`); Repeater đổi `/api/orders/241` → `242` → **200** (đơn user 23, địa chỉ, tổng tiền); `kb2_bola.py` đọc **20/20** đơn lạ + `/invoice` 200; cảnh Wazuh (clip bổ sung 16/12, thay cảnh archives cũ): `rule.id: 100220 or 100221` (20:05–20:15) ra **No results**, rồi `rule.id: 100110 and data.path: /api/orders*` ra **46 hits** `GET /api/orders/{id}/invoice -> 200` (có log, không cảnh báo) | Đủ, đã thay cảnh archives bằng cảnh alerts đúng khoảng giờ. Header trang hiện "trang (pwned)" do đổi `full_name` từ lượt KB4 thử trước, nên `seed` lại nếu quay lại |
| `KB2_After` | 16/12 | 1:54 | `.env` After; Repeater `/api/orders/242` + proof mới (`burp_dpop.py ... --token`) → **404**; `/242/invoice` → **200**; `kb2_bola.py --dpop` 404 rồi 423 khi tài khoản bị khóa; Dashboard **100221** (Lộ dữ liệu, đơn #242 qua `/invoice`) + **100220**; `active-responses.log` có `LOCK rule 100212` (lượt KB1) và `LOCK rule 100220`; đăng nhập nhận 423; Quản lý user "Dò đơn hàng của người khác (BOLA) · luật 100220 · tự mở sau 14 phút"; Mở khóa → **100270** | Đủ, có cả phần mới §5 |
| `KB3b_Before` | 11/12 | 1:08 | `.env` (`TOKEN_ROTATION=off`, `DPOP=off`); bắt `POST /auth/refresh` của nạn nhân, Repeater gửi lại cùng cookie nhiều lần → **200** mỗi lần, access token mới gọi `/api/me` 200; cảnh Wazuh (clip bổ sung 16/12, thay cảnh archives cũ): `rule.id: 100230 or 100231` (23:35–23:45) ra **No results**, rồi `rule.id: 100120` ra **15 hits** refresh/logout của `trang`, mở Document Details thấy `data.src_ip: 192.168.50.10` (IP Kali) | Đủ, đã thay cảnh archives bằng cảnh alerts đúng khoảng giờ |
| `KB3b_Middle` | 11/12 | 0:35 | `.env` (`TOKEN_ROTATION=on`, `DPOP=off`); gửi lại cookie đã dùng → **401** `invalid credentials`; Dashboard **100230** | **Bỏ khỏi demo chính** (chốt 2026-12-16, report-week8 §4), giữ làm clip dự phòng khi bị hỏi "rotation bắt reuse rồi thì cần gì DPoP". Thiếu cảnh nạn nhân bị đăng xuất (cột "Nạn nhân: mất phiên" §3.5) nên chưa chứng minh được điểm riêng; so sánh 3 trạng thái chuyển vào báo cáo viết |
| `KB4_Before` | 11/12 | 1:14 | `.env` (`OBJECT_AUTHZ=on`, `PROPERTY_AUTHZ=off`, `DPOP=off`); user `vy` sửa hồ sơ, Repeater thêm `"role":"admin"` → **200**, `/api/me` trả `role: admin`; `GET /api/orders` (danh sách mọi đơn) và `/api/orders/248` của user 20 → 200 dù `OBJECT_AUTHZ=on` | Đã **cắt** cảnh Wazuh archives ở cuối (sai dữ liệu: mở archives không lọc, toàn sự kiện SCA). Clip kết ở Burp đọc đơn người khác. **Không quay lại** cảnh Wazuh Before cho KB4: lúc quay 11/12 luật tùy chỉnh trên Wazuh vẫn bật nên `role_change` ở Before vẫn làm **100261 nổ** (không ra "No results") — ý "Before không chặn, chỉ phát hiện sau khi đã thành admin" đưa vào báo cáo viết (chốt 2026-12-16) |

**Còn phải quay:**

1. **KB3a Before + After** (§3.4), After phải có **100232** khi phát lại bị 401. Đã sửa `DEFAULT_COLLECTOR` trong
   `malicious-ad.tsx` về IP lab Kali `192.168.50.10` (2026-12-16) để link nạn nhân còn `/products?kb3a=1` (collector
   nằm trong SDK, không lộ trên URL) — **phải `up -d --build` lại frontend trên Web Server trước khi quay**.
2. **KB3b After** (§3.5): proof ký bằng khóa kẻ tấn công → 401, nạn nhân giữ phiên, **100231** (không khóa tài khoản).
3. **KB4 After** (§3.6): thêm `role` → **422**, **100262** (không khóa tài khoản).
4. **Token + DPoP** (§3.7): chiếu code, không cần lab. Kiểm lại số dòng trước khi chiếu.

KB4 Before **không quay lại** cảnh Wazuh (xem bảng trên): đã cắt cảnh archives, ý "Before không chặn" đưa vào báo cáo viết.

**Ảnh §4 lấy từ clip có sẵn:** màn hình 423 và Quản lý user có lý do khóa + nút Mở khóa (KB1 After, khoảng 1:45–1:55),
cảnh báo 100270 (KB2 After, khoảng 1:50). Hình 5.9, 5.10 chờ KB3a; Hình 5.15 (KB4 đăng nhập sau khi bị khóa) dùng chung màn 423 từ KB1/KB2 After, sửa chú thích (KB4 After không khóa nên không có 423 riêng).

**Lưu ý nhỏ (không cần quay lại):** các clip quay ngày 11/12 (KB1/KB2/KB3b/KB4 Before) còn header
`Referrer-Policy: unsafe-url` trong response, là cấu hình cũ trước khi gỡ `TOKEN_IN_URL` cùng ngày. Không ảnh hưởng nội
dung KB; nếu cô hỏi thì giải thích là bản build trước khi đổi KB3a.

## 4. Ảnh cần cho báo cáo cuối kỳ

| Ảnh | Việc | Lấy từ |
| --- | --- | --- |
| Hình 5.9 KB3a Before | Chụp lại | §3.4, Burp có request `?t=` chứa token + pop-up trên trang sản phẩm |
| Hình 5.10 KB3a After | Chụp lại | §3.4, phát lại Bearer trả 401 (DPoP) |
| Hình 5.15 KB4 đăng nhập sau khi bị khóa | Chụp lại, sửa chú thích 401 → 423 | §3.6 |
| Mới: màn hình 423 "liên hệ CSKH" | Chụp thêm | §3.3 |
| Mới: Quản lý user có cột Trạng thái (lý do + luật + "đến khi admin mở khóa") + nút Mở khóa | Chụp thêm | §3.3, hoặc KB1 After (100212) |
| Mới: cảnh báo 100270 trên Dashboard | Chụp thêm | §3.3 |
| Hình 2.6 Trộm token qua quảng cáo độc hại + DPoP | Vẽ lại: hook fetch → bấm × mở tab `?t=` → phát lại Before 200 / After 401 | – |

## 5. Gói A: luật "đã lộ" theo nhận xét của cô (2026-12-13)

Nhận xét: đã có mở khóa tài khoản từ trang admin, nhưng phía Wazuh chưa có luật nào báo khi trong các KB có thứ **đã lộ**
và bị kẻ tấn công lấy được. Các luật cũ chỉ báo **lần thử** (dò quá ngưỡng, dùng lại token, thử leo quyền).

| KB | Đã lộ | Sự kiện app (mới) | Luật | Phản ứng |
| --- | --- | --- | --- | --- |
| KB1 After | Tài khoản bị chiếm **trước** ngưỡng 8 username | `stuffing_compromise`: lúc IP bị gắn cờ, truy ngược login thành công từ IP đó | **100212** (12) | **Khóa tài khoản** + thu hồi token (`revoke_session.sh`) |
| KB2 | Đơn của người khác đã trả 200 (`/{id}` khi `OBJECT_AUTHZ=off`, `/invoice` luôn); cần `BEHAVIOR_MODULE=on` nên trong video chỉ thấy ở After (`/invoice`) | `foreign_object_read` (kèm `object_id`, `owner_user_id`, `route`) | **100221** (12) | Chỉ cảnh báo (khóa vẫn theo 100220, giữ số liệu đã đo) |
| KB3a After | Token bị trộm phát lại từ Kali (bị DPoP chặn 401) | `access_key_mismatch` | **100232** (12) | Chỉ cảnh báo (không đá nạn nhân) |
| T6 | ~26 cảnh báo "tài khoản bị khóa" mỗi lượt KB2 | – | 100203 hạ level 5, **100205** gộp 5 lần/2 phút | Chỉ cảnh báo |

Ma trận phản ứng theo độ tin cậy: `docs/wazuh-response.md`. Chi tiết sự kiện: `docs/behavior-module.md` §5,
`docs/log-format.md`. Test: `test_behavior.py`, `test_dpop_server.py`, `test_logging_json.py`, `test_wazuh_rules.py`,
`test_wazuh_ar_scripts.py` (352 pass).

**Bổ sung sau rà soát "giống doanh nghiệp" (2026-12-14):**
- **Khóa đến khi admin mở cho tín hiệu chắc chắn.** Trước đây mọi lần khóa tự mở sau 15 phút: KB1 kẻ tấn công có mật
  khẩu đăng nhập lại được, KB4 còn tệ hơn vì role vẫn là `admin`. Nay `/internal/lock` có `permanent`; 100212 và 100261
  khóa đến khi admin mở, 100220 (theo ngưỡng) vẫn khóa 15 phút. Số liệu đã đo không đổi.
- **Lý do khóa.** Redis lưu `{reason, rule_id, since}`; trang Quản lý user hiện ví dụ "Tài khoản bị chiếm (credential
  stuffing) · luật 100212 · lúc … · đến khi admin mở khóa". Nên chụp màn hình này cho báo cáo (thay ảnh "Quản lý user có
  nút Mở khóa" ở §4).
- KB4: active response không trả role về; admin hạ role thủ công trước khi mở khóa (ghi trong giới hạn).
- Test: 357 pass.

**Việc còn lại trên lab:**
1. `up -d --build api frontend` (code app + trang Quản lý user mới).
2. Chép `minishop_rules.xml` vào `local_rules.xml`, thêm khối `<active-response>` 100212 từ `ar-config.xml` vào
   `ossec.conf` trên Wazuh Server, chép `revoke_session.sh` mới sang agent Web Server; `wazuh-logtest` với một dòng
   mỗi loại sự kiện mới, rồi `systemctl restart wazuh-manager` (Thiện).
3. Khi quay các clip After: **KB1 After** thêm cảnh 100212, dòng `LOCK` trong `active-responses.log`, chủ tài khoản đăng
   nhập nhận 423, admin mở khóa; **KB2 After** thêm 100221 ở cảnh cuối `/invoice`; **KB3a After** thêm 100232 khi phát lại
   bị 401. Các clip Before **không đổi**: profile Before có `BEHAVIOR_MODULE=off`, `DPOP=off` nên không sinh sự kiện mới.
   Chỉ clip KB4 Before: nếu Dashboard có lộ cảnh báo 100203 (đăng nhập lại nhận 423) thì đó là mô tả/mức cũ
   ("quá nhiều lần login sai", mức 10); không cần quay lại, cắt khung đó hoặc không nhắc tới.
4. Đo lại dòng KB1 After của bảng 10 lượt (`reports/Tuan8/KetQua_BeforeAfter.md`): "1 tài khoản mỗi lượt, rồi bị khóa".

Lời thoại KB1 After (thay câu cuối): "Vẫn mất 1 tài khoản nằm trước ngưỡng, nhưng ngay lúc IP bị gắn cờ, hệ thống truy
ngược các lần đăng nhập thành công từ IP đó, Wazuh nổ 100212 và khóa tài khoản, thu hồi mọi phiên của kẻ tấn công. Chủ
tài khoản đăng nhập sẽ được báo liên hệ CSKH."

**Giới hạn (đưa vào báo cáo):** 100212 vẫn dựa vào 100210 nên đánh chậm / rải IP không nổ; người thật chung NAT có thể bị
khóa nhầm (admin mở khóa). 100232 chỉ có ở After; Before phát lại thành công mà không có tín hiệu.

**Hướng phát triển (báo cáo, không làm để video không dài):** gửi email/SMS báo khách khi tài khoản bị khóa vì đã lộ;
bắt đổi mật khẩu (và thu hồi mọi phiên) trước khi dùng lại sau khi admin mở khóa — thiếu bước này thì kẻ tấn công có
mật khẩu vẫn đăng nhập lại được sau khi mở khóa; MFA / xác minh thêm khi đăng nhập từ IP lạ; kiểm mật khẩu đã lộ
(kiểu HIBP); SRI + quét dependency cho frontend (gốc của KB3a); tạo ticket SOC tự động từ cảnh báo.

## 6. Nhật ký

- 2026-12-11: tạo file, viết kế hoạch tuần và kịch bản quay video bằng Burp.
- 2026-12-11: đổi bản chất KB3a từ "rò token qua Referer (trang tĩnh `/kb3a/`, cờ `TOKEN_IN_URL`)" sang "SDK quảng
  cáo độc hại nhúng trong SPA trộm token in-memory (hook `fetch`) + bấm × mở tab sang Kali (`?t=`)"; control đổi
  thành `DPOP`. Gỡ hẳn `TOKEN_IN_URL` (config/auth/main/run/nginx/compose/.env + test), xóa `frontend/public/kb3a/`
  và snippet `referrer_*.conf`, thêm `frontend/src/kb3a/malicious-ad.tsx`, viết lại `attacks/kb3a_collector.py`,
  cập nhật `scenarios.md` + `token-design.md` §8 + CLAUDE.md. **Việc còn lại:** rebuild lab, quay lại §3.4 và chụp
  lại Hình 5.9 / 5.10 / 2.6 theo kịch bản mới.
- 2026-12-13: gói A theo nhận xét của cô (§5): sự kiện `stuffing_compromise`, `foreign_object_read`,
  `access_key_mismatch`; luật 100212 (khóa tài khoản), 100221, 100232; sửa 100203 + thêm 100205 (T6). Code + test xong,
  chưa cài lab, chưa quay lại clip.
- 2026-12-14: khóa `permanent` cho 100212/100261 + lưu và hiện lý do khóa trên trang admin. Chưa cài lab.
- 2026-12-16: rà 7 clip trong `reports/Video/New/` (§3.10). Lab đã chạy code gói A (100212, 100221, 100270 có trong clip).
  Đủ: KB1 Before/After, KB2 Before/After, KB3b Before, KB3b chỉ rotation. KB4 Before thiếu cảnh 100261/LOCK/423. Còn
  quay: KB3a ×2, KB3b After, KB4 After, token/DPoP.
