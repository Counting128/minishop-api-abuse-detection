# Báo cáo tuần 10

> **Đây là báo cáo sống của tuần 10.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi xong. Việc đã xong giữ
> lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Tuần 10 bắt đầu 2026-12-14, sau tuần 9 (`reports/Tuan9/report-week9.md`). Các mục ngày 14–17/12 trước đây ghi
> trong report-week9, nay chuyển sang đây. Ảnh, script vẽ hình và bản sao lưu báo cáo để ở `reports/Tuan10/`, clip
> ở `reports/Video/New/`.
>
> **Quy ước ngày:** file này ghi ngày để theo dõi tiến độ. Báo cáo gửi cô (docx/pdf) và video **không ghi ngày**.

## 1. Kế hoạch

| # | Việc | Nguồn | Trạng thái |
| --- | --- | --- | --- |
| W1 | Khóa đến khi admin mở cho 100212/100261, lưu và hiện lý do khóa (§5) | Rà soát 14/12 | [x] Code + test (357 pass), đã chạy trên lab (clip KB1/KB2 After) |
| W2 | Quay và edit 10 clip KB, rà từng khung (§2) | report-week9 T3 | [x] Còn clip token/DPoP (report-week9 §3.7) |
| W3 | Cắt và chụp lại ảnh cho báo cáo cuối kỳ (§3) | report-week9 T4 | [x] |
| W4 | Sửa `BaoCao_CuoiKy_DACN.docx` cho khớp code (§4) | report-week9 T5 | [x] Mọi hình đã khớp code (65 hình) |
| W5 | Sửa `run_e2e.py`: đăng nhập khi bị khóa kỳ vọng 423 (trước ghi 401) | Rà ảnh 17/12 | [x] Đã chạy trên lab: Before 67/67, After 78/78 |
| W7 | Đo lại Bảng 4.3 (E2E 3 profile, UI, tranh chấp nhiều tab) | Rà ảnh 17/12 | [x] Before 67/67, KB3b 71/71, After 78/78, UI 22/22, tranh chấp nhiều tab đạt |
| W6 | Việc mang từ tuần 9: T8 (vì sao `/auth/refresh` After nhanh hơn), T9 (script thuyết minh), T10 (slide final) | report-week9 §2 | [ ] |

## 2. Rà các clip đã quay (2026-12-16, bổ sung 2026-12-17)

Clip nằm ở `reports/Video/New/` (`*_edit.mp4`, 1920×1128, 60 fps, không tiếng). Clip cũ (kịch bản trước Burp, KB3a
kiểu Referer) dời sang `reports/Video/Old/`, không dùng nữa. Đã xem bằng cách trích khung hình theo từng đoạn 5 s.
Ngày 17/12 rà thêm từng khung (1/60 s) ở mọi chỗ nối của các clip mới: bảng Win+V mờ dần vẫn còn 2–6 khung sau chỗ
cắt nên phải lùi điểm cắt; đã xóa 1 khung bảng Win+V sót ở KB4 After (0:53.9) và 2 khung chớp terminal ở chỗ nối
(KB3b After 1:02.77, KB4 After 1:32.15).

| Clip | Ngày quay | Dài | Có gì | Đánh giá |
| --- | --- | --- | --- | --- |
| `KB1_Before` | 11/12 | 1:02 | `.env` (`TRUST_ANY_XFF=on`, `BEHAVIOR_MODULE=off`); Repeater `/auth/login` với XFF 1.2.3.4 / 1.2.3.5, `app.json` ghi `src_ip` giả; `kb1_stuffing.py` chiếm **5 tài khoản** (trang, vy, bao, yen, tuan); Dashboard lọc 100210 không có kết quả | Đủ |
| `KB1_After` | 15/12 | 1:55 | `.env` After; Burp gửi XFF 1.2.3.5 nhưng `app.json` ghi IP thật 192.168.50.10; `kb1_stuffing.py --dpop` chiếm 1 tài khoản (trang, request 6), sau đó chuyển sang **403** (từ `[50/500]` đến hết đều 403), kết thúc 1/499; Dashboard có **100210**, **100212** (12), 100202, 100200; trang Quản lý user hiện trang "Đang bị khóa · Tài khoản bị chiếm (credential stuffing) · luật 100212 · đến khi admin mở khóa"; trang đăng nhập nhận thông báo 423 "liên hệ CSKH"; admin bấm Mở khóa (hộp xác nhận) | Đủ, có cả phần mới (report-week9 §5). Đoạn chạy `curl /health` chỉ thấy gõ lệnh, không rõ kết quả 403 trên màn hình |
| `KB2_Before` | 11/12 | 0:59 | `.env` (`OBJECT_AUTHZ=off`, `BEHAVIOR_MODULE=off`); Repeater đổi `/api/orders/241` → `242` → **200** (đơn user 23, địa chỉ, tổng tiền); `kb2_bola.py` đọc **20/20** đơn lạ + `/invoice` 200; cảnh Wazuh (clip bổ sung 16/12, thay cảnh archives cũ): `rule.id: 100220 or 100221` (20:05–20:15) ra **No results**, rồi `rule.id: 100110 and data.path: /api/orders*` ra **46 hits** `GET /api/orders/{id}/invoice -> 200` (có log, không cảnh báo) | Đủ, đã thay cảnh archives bằng cảnh alerts đúng khoảng giờ. Header trang hiện "trang (pwned)" do đổi `full_name` từ lượt KB4 thử trước, nên `seed` lại nếu quay lại |
| `KB2_After` | 16/12 | 1:54 | `.env` After; Repeater `/api/orders/242` + proof mới (`burp_dpop.py ... --token`) → **404**; `/242/invoice` → **200**; `kb2_bola.py --dpop` 404 rồi 423 khi tài khoản bị khóa; Dashboard **100221** (Lộ dữ liệu, đơn #242 qua `/invoice`) + **100220**; `active-responses.log` có `LOCK rule 100212` (lượt KB1) và `LOCK rule 100220`; đăng nhập nhận 423; Quản lý user "Dò đơn hàng của người khác (BOLA) · luật 100220 · tự mở sau 14 phút"; Mở khóa → **100270** | Đủ, có cả phần mới (report-week9 §5) |
| `KB3b_Before` | 11/12 | 1:08 | `.env` (`TOKEN_ROTATION=off`, `DPOP=off`); bắt `POST /auth/refresh` của nạn nhân, Repeater gửi lại cùng cookie nhiều lần → **200** mỗi lần, access token mới gọi `/api/me` 200; cảnh Wazuh (clip bổ sung 16/12, thay cảnh archives cũ): `rule.id: 100230 or 100231` (23:35–23:45) ra **No results**, rồi `rule.id: 100120` ra **15 hits** refresh/logout của `trang`, mở Document Details thấy `data.src_ip: 192.168.50.10` (IP Kali) | Đủ, đã thay cảnh archives bằng cảnh alerts đúng khoảng giờ |
| `KB3b_Middle` | 11/12 | 0:35 | `.env` (`TOKEN_ROTATION=on`, `DPOP=off`); gửi lại cookie đã dùng → **401** `invalid credentials`; Dashboard **100230** | **Bỏ khỏi demo chính** (chốt 2026-12-16, report-week8 §4), giữ làm clip dự phòng khi bị hỏi "rotation bắt reuse rồi thì cần gì DPoP". Thiếu cảnh nạn nhân bị đăng xuất (cột "Nạn nhân: mất phiên" report-week9 §3.5) nên chưa chứng minh được điểm riêng; so sánh 3 trạng thái chuyển vào báo cáo viết |
| `KB4_Before` | 11/12 | 1:14 | `.env` (`OBJECT_AUTHZ=on`, `PROPERTY_AUTHZ=off`, `DPOP=off`); user `vy` sửa hồ sơ, Repeater thêm `"role":"admin"` → **200**, `/api/me` trả `role: admin`; `GET /api/orders` (danh sách mọi đơn) và `/api/orders/248` của user 20 → 200 dù `OBJECT_AUTHZ=on` | Đã **cắt** cảnh Wazuh archives ở cuối (sai dữ liệu: mở archives không lọc, toàn sự kiện SCA). Clip kết ở Burp đọc đơn người khác. **Không quay lại** cảnh Wazuh Before cho KB4: lúc quay 11/12 luật tùy chỉnh trên Wazuh vẫn bật nên `role_change` ở Before vẫn làm **100261 nổ** (không ra "No results") — ý "Before không chặn, chỉ phát hiện sau khi đã thành admin" đưa vào báo cáo viết (chốt 2026-12-16) |
| `KB3a_Before` | 17/12 | 0:19 | `.env` (5 cờ đều `off`); Kali chạy `kb3a_collector.py`; nạn nhân `trang` đang đăng nhập mở `/products?kb3a=1` → pop-up "GIẢM 50%", bấm × mở tab mới `https://192.168.50.10:8443/uu-dai?t=<access token>` ("Cảm ơn bạn đã quan tâm!"); collector in token và phát lại `GET /api/me` → **200**, hồ sơ `trang`; Dashboard `rule.id: 100232` ra **No results** | Đủ. Không có cảnh Burp: token trên `?t=` thấy ngay ở thanh địa chỉ tab mới và trong terminal collector |
| `KB3a_After` | 17/12 | 0:38 | `.env` `DPOP=on`; cùng thao tác như Before, collector vẫn lấy được chuỗi token nhưng phát lại `GET /api/me` → **401** (2 lần); Dashboard **100232** **2 hits** lúc 00:17:44 khớp 2 lần 401; `active-responses.log` không có `LOCK` mới; nạn nhân quay lại shop, "Đơn của tôi" vẫn bình thường | Đủ. Cảnh Wazuh là clip bổ sung quay lại cùng ngày, đặt sau cảnh collector 401 |
| `KB3b_After` | 16/12 | 1:14 | `.env` (`TOKEN_ROTATION=on`, `DPOP=on`); bắt `POST /auth/refresh` của nạn nhân, Repeater gửi cookie + proof ký bằng khóa kẻ tấn công (`burp_dpop.py`) → **401**; clip bổ sung: xóa hẳn header `DPoP` → **401**; Dashboard **100231** (3 hit ở lượt chính + hit của lượt xóa header, đặt sau); không có 100230, không `LOCK`; nạn nhân vẫn dùng web | Đủ. Lần gửi đầu dùng lại proof cũ của nạn nhân → 401 do trùng `jti`, cố ý không ghi log (`auth.py`) nên không sinh 100231, nếu cô hỏi thì giải thích |
| `KB4_After` | 16/12 | 2:00 | `.env` (`PROPERTY_AUTHZ=on`, `DPOP=on`); Repeater `PATCH /api/me` thêm `"role":"admin"` + proof mới → **422** `extra_forbidden`; `GET /api/me` vẫn `customer`; `GET /api/orders/241` (đơn người khác) → **404**; Dashboard **100262** (21:49:23, chỉ cảnh báo); `active-responses.log` không khóa; `vy` đăng nhập lại bình thường, hồ sơ "vy · Khách hàng" | Đủ. Ghép từ 3 lần quay (lần 2 đăng nhập lại vì access token hết hạn 300 s) |

**Còn phải quay:** chỉ còn **Token + DPoP** (report-week9 §3.7): chiếu code, không cần lab. Kiểm lại số dòng trước khi chiếu.
Đã quay xong KB3a Before/After (17/12), KB3b After và KB4 After (16/12).

KB4 Before **không quay lại** cảnh Wazuh (xem bảng trên): đã cắt cảnh archives, ý "Before không chặn" đưa vào báo cáo viết.

**Ảnh §3 đã cắt (2026-12-17)** từ các clip trên, để ở `reports/Tuan10/screenshots/`, danh sách ở §3. Hình 5.15 (KB4
đăng nhập sau khi bị khóa) dùng màn 423 từ KB1 After, sửa chú thích (KB4 After không khóa nên không có 423 riêng).

**Lưu ý nhỏ (không cần quay lại):** các clip quay ngày 11/12 (KB1/KB2/KB3b/KB4 Before) còn header
`Referrer-Policy: unsafe-url` trong response, là cấu hình cũ trước khi gỡ `TOKEN_IN_URL` cùng ngày. Không ảnh hưởng nội
dung KB; nếu cô hỏi thì giải thích là bản build trước khi đổi KB3a.

## 3. Ảnh cần cho báo cáo cuối kỳ

Ảnh cắt từ clip (2026-12-17), để ở `reports/Tuan10/screenshots/`. Chú thích gợi ý thay cho chú thích cũ (Hình 5.9,
5.10 cũ mô tả kịch bản Referer đã bỏ).

| Ảnh | Việc | File (`reports/Tuan10/screenshots/`) | Chú thích gợi ý |
| --- | --- | --- | --- |
| Hình 5.9 KB3a Before | [x] Chụp lại | `Hinh5.9a_KB3a_Before_popup.png`, `Hinh5.9b_KB3a_Before_tab_uu-dai_t.png`, `Hinh5.9c_KB3a_Before_collector_200.png`; thêm `Hinh5.9d_KB3a_Before_Wazuh_khong_canh_bao.png` nếu cần | KB3a Before: bấm × trên quảng cáo mở tab mang token sang máy thu thập, phát lại /api/me trả 200 |
| Hình 5.10 KB3a After | [x] Chụp lại | `Hinh5.10a_KB3a_After_collector_401.png`, `Hinh5.10b_KB3a_After_Wazuh_100232.png` | KB3a After: token vẫn bị lấy nhưng phát lại trả 401 (DPoP), Wazuh báo 100232 |
| Hình 5.15 KB4 đăng nhập sau khi bị khóa | [x] Chụp lại, sửa chú thích 401 → 423 | `Hinh5.15_dang_nhap_423.png` (màn từ KB1 After, cùng thông báo) | Đăng nhập sau khi bị khóa: 423, yêu cầu liên hệ CSKH |
| Mới: màn hình 423 "liên hệ CSKH" | [x] | Dùng chung `Hinh5.15_dang_nhap_423.png` | – |
| Mới: Quản lý user có lý do khóa + nút Mở khóa | [x] | `Moi_QuanLyUser_khoa_100212_MoKhoa.png` (KB1, "đến khi admin mở khóa"); `Moi_QuanLyUser_khoa_100220_tu_mo.png` (KB2, "tự mở sau 14 phút") | Trang Quản lý người dùng: lý do khóa, luật, thời điểm và nút Mở khóa |
| Mới: cảnh báo 100270 trên Dashboard | [x] | `Moi_Wazuh_100270_mo_khoa.png` (cùng 100220, 100221) | Wazuh: admin mở khóa (100270) sau cảnh báo BOLA (100220) và lộ dữ liệu (100221) |
| Hình 5.8 sự kiện bola_suspect + dòng REVOKE | [x] Chụp lại: ảnh cũ là dòng `REVOKE: rule 100220`, lab hiện ghi `LOCK` | `Hinh5.8a_Wazuh_100220_100221.png` (100220 lúc 01:49:07.951 UTC+7), `Hinh5.8b_AR_log_LOCK_100220.png` (`LOCK: rule 100220` lúc 18:49:08Z) | Cảnh báo 100220 và dòng LOCK trong active-responses.log cách nhau chưa tới 1 giây |
| Chú thích Hình 4.1, 4.3 | [x] Đã đổi "App VM" → "Web Server" toàn văn (19 chỗ) | – | Hình 4.1. Dashboard Wazuh: agent của Web Server đang hoạt động; Hình 4.3. Cổng 8081 chỉ nghe ở 127.0.0.1 của Web Server |
| Thêm (tùy chọn): 100212 + LOCK của KB1 | [x] | `Moi_Wazuh_100212_KB1.png`, `Moi_AR_log_LOCK_100212.png` | KB1 After: đăng nhập thành công từ IP đang dò bị báo 100212 và khóa tài khoản |
| Hình 2.6 Trộm token qua quảng cáo độc hại + DPoP | [x] Vẽ lại (2026-12-17): hook fetch → bấm × mở tab `?t=` → phát lại Before 200 / After 401 + 100232 | `Hinh2.6_trom_token_quang_cao_DPoP.png` (script vẽ: `reports/Tuan10/ve_hinh2.6.py`, cùng kiểu matplotlib với các hình cũ) | Trộm access token qua quảng cáo độc hại và vai trò của DPoP |

## 4. Đã sửa trong `BaoCao_CuoiKy_DACN.docx` (2026-12-17)

- **Ảnh:** thay Hình 2.6 (vẽ lại), 5.8, 5.9, 5.10, 5.15 (các hình chương 5 nay mang số mới, xem dưới); thêm 2 hình
  mới ở KB1 After: **Hình 5.5** (100212 + dòng `LOCK`) và **Hình 5.6** (Quản lý user: lý do khóa + Mở khóa). Các hình
  chương 5 từ 5.5 cũ trở đi lùi 2 số (5.8 cũ → 5.10, 5.9 → 5.11, 5.10 → 5.12, 5.15 → 5.17…), tham chiếu trong bài
  đã đổi theo. Mục lục, danh mục hình, danh mục bảng đã cập nhật số trang bằng Word.
- **KB3a** viết lại theo kịch bản SDK quảng cáo + DPoP ở chương 1 (1.1.2, phạm vi), chương 2 (chuỗi tấn công; mục 2.7 đổi tên thành "Trộm
  access token bằng mã độc chạy trong trang"), mục 4.3, Bảng 4.2 (`kb3a_collector.py`), 5.2.3 (đổi tên), Bảng 3.10,
  5.10, 5.12, 5.9, 6.2. Bỏ cờ `TOKEN_IN_URL` (bảng cờ 3.4, khối `.env` ở 4.x, "bảy cờ" → "sáu cờ").
- **Khóa tài khoản / gói A:** Bảng 3.6 thêm 3 sự kiện (`stuffing_compromise`, `foreign_object_read`,
  `access_key_mismatch`); Bảng 3.8 thêm 100205, 100212, 100221, 100232, 100270 (12 → 17 luật); Bảng 3.9 đổi 100220
  sang `/internal/lock` 900 s, 100212/100261 khóa đến khi admin mở; thêm đoạn về thời hạn khóa, 423, trang Quản lý
  user, 100270 (3.9.2); `revoke_session.sh` 142 dòng, năm khối `<active-response>` (4.5.2).
- **KB2 After** theo số đo lại tuần 8 (khóa tài khoản): 5.2.2, Bảng 5.2 (1,54 / 1,24 s; invoice lộ 0 ở 9/10 lượt,
  1 ở 1 lượt), Bảng 5.5 (lượt 3/10, `LOCK`, 56 request bị 401/403, kết thúc 6,78 s). Hình 5.19 (bảng `measure.py`)
  nay ghép 3 ảnh thật ở `Tuan8/screenshots`: (a) Before, (b) After, (c) KB2 After đo lại (`KB2LOCK_after_measure_summary.png`,
  thay dòng kb2 ở (b)); chú thích và đoạn dẫn Bảng 5.2 sửa theo.
- **KB1/KB4:** 5.2.1 thêm 100212 + 423 + Quản lý user; 5.2.5 đổi 401 → 423, khóa đến khi admin mở; giới hạn 5.9, 6.2
  sửa theo; 6.3 thêm 2 hướng phát triển (quy trình khôi phục sau khóa; SRI + quét phụ thuộc).
- Chương 6: 327 → 357 test (số pass ngày 14/12).
- **Hình 3.7** vẽ lại (`Tuan10/ve_hinh3.7.py`): block_ip.sh ← 100210, 100241; revoke_session.sh ← 100212, 100220,
  100261 gọi `/internal/lock`; trả 403 / 401 / 423; thêm ô thời hạn khóa (900 s hoặc đến khi admin mở, 100270).
- **Hình 4.18** tạo lại từ `deploy/wazuh/revoke_session.sh` dòng 82–140 (`Tuan10/ve_hinh4.18.py`, đọc thẳng file, không
  gõ tay); chú thích: "ba nhánh 100212, 100220, 100261 đều gọi /internal/lock". Mục lục/danh mục cập nhật lại bằng
  Word (110 trang).
- **Rà toàn bộ 65 hình (2026-12-17, lần 2)** và sửa thêm:
  - **Hình 1.2** vẽ lại: ô "Token bị lộ (Referer, log)" → "Token bị trộm (mã độc trong trang) → phát lại".
  - **Hình 3.1** vẽ lại: mũi tên phản ứng chỉ còn `/internal/lock`; FastAPI thêm "chặn đăng nhập khi bị khóa (423)";
    Redis thêm "cờ khóa". Script: `Tuan10/ve_hinh1.2_3.1.py`.
  - **Hình 4.11** (`behavior.py` dòng 55–86), **4.12** (`_record_login_failure`, dòng 144–189), **4.19**
    (`kb1_stuffing.py` dòng 74–101, có `xff_ips`, `dpop`): tạo lại từ code hiện tại bằng `Tuan10/ve_hinh4.18.py`
    thay cho ảnh nano cũ (khóa `global_login` cũ theo IP, chữ ký `attack` cũ).
  - Đoạn văn dẫn Hình 4.11: "ba nhóm khóa" → "bốn nhóm khóa", thêm `behavior:kb1_ok:<src_ip>`; chú thích 4.11 sửa theo.
  - Mục lục/danh mục cập nhật lại bằng Word (vẫn 110 trang).
- **Hình 4.13** thay bằng ảnh Bảo chụp trên lab 17/12 (`Hinh4.13_cau_hinh_khoi_dong.png`; ảnh gốc 1 dòng rất rộng lưu ở
  `..._goc.png`, bản dùng trong báo cáo cắt mỗi dòng làm hai để chữ đọc được). Ảnh mới không còn `TOKEN_IN_URL`, ngưỡng
  KB1 = 8. Ảnh chụp ở profile Before (`BEHAVIOR_MODULE=off`) nên chú thích đổi "BEHAVIOR_MODULE=on và các ngưỡng" →
  "sáu cờ và các ngưỡng". Ghi chú: `dpop_iat_window_s` trên lab là 300, `.env.example` ghi 60; đoạn cấu hình §5.1.3 đã sửa theo lab (rà lần 4).
- **Sửa chữ còn sót (rà lần 3):** "327 test" → 357 (mục 4.7.1 và tóm tắt Chương 4); "Bảng 3.3 liệt kê bảy cờ" → sáu
  cờ; đoạn DPoP "lấy được token qua … Referer" → "qua mã độc chạy trong trang"; Bảng 4.3 dòng E2E Before 69/69 → **67/67**
  (chạy lại trên lab 17/12 bằng `run_e2e.py` mới, ảnh `screenshots/E2E_before_67_67.png`; ít hơn 2 bước vì đã bỏ các
  kiểm `TOKEN_IN_URL`).
- **Hình 5.20** vẽ lại (`Tuan10/ve_hinh5.20.py`, số liệu `Tuan8/KetQua_BeforeAfter.md`): chú giải đưa lên trên, không
  còn đè nhãn 10/10 của cột KB1.
- **Rà nội dung chữ với code (rà lần 4, 2026-12-17)**, sửa 11 chỗ:
  - §5.1.1 bỏ "và chấp nhận token trên URL" (cờ `TOKEN_IN_URL` đã bỏ).
  - §5.1.3 đoạn `.env`: `DPOP_IAT_WINDOW_S=300` (khớp Hình 4.13 lab), thêm `LOCK_DEFAULT_S=900`.
  - §3.6.4 `/internal/lock`: thêm khóa đến khi admin mở (`permanent: true`, luật 100212, 100261).
  - Bảng 3.4 thêm `POST .../{id}/unlock` (admin).
  - Bảng 4.1 số dòng theo code hiện tại: main+run 251, config 226, auth 420, security 317, behavior 286,
    logging_json 246, routers 678; Bảng 4.2 `incident_timeline.py` 259.
  - Số test DPoP: §4.2.4 "35 test DPoP phía máy chủ" (13 proof hỏng tham số hóa), §4.7.1 "45 test cho DPoP
    (35 phía máy chủ, 10 cho thư viện ký proof)". Đếm từ mã nguồn, chưa chạy pytest (máy dev thiếu `fakeredis`).
  - Log `audit` gồm cả `account_unlock` (Bảng 3.7, §4.2.6).
  - Bảng 2.2 thêm T1078 (100212), T1498 (100241), T1595 (100251); TLTK [9] liệt kê đủ 9 mã.
  - §4.1.3 rate limit thêm `/redoc`, `/openapi.json`.
- **Bộ luật và phụ lục (rà lần 5, 2026-12-17):**
  - §3.9.1 viết lại theo đúng `minishop_rules.xml`: 28 luật, ba lớp (nền 1001xx 6 luật; lớp sự kiện 100200, 100201,
    100203, 100240, 100250; lớp cảnh báo 17 luật).
  - Bảng 3.8 đổi tên "Các luật trong dải 1002xx", thêm 5 luật lớp sự kiện (đủ 22 luật); 100212 ATT&CK
    "T1078, T1110.004" như file luật. Mức, tần suất, cửa sổ của mọi dòng đã đối chiếu khớp.
  - Chương 6: "17 luật tương quan" → "28 luật (trong đó 17 luật sinh cảnh báo)".
  - Thêm **Phụ lục C** (decoder + `minishop_rules.xml`) và **Phụ lục D** (`ar-config.xml`), nguyên văn từ
    `deploy/wazuh/`, bỏ khối chú thích đầu file và đường dẫn `docs/`; không kèm hai script (đã trích ở Hình 4.17, 4.18).
    Báo cáo 110 → 118 trang.
  - Sửa 2 dòng chú thích cũ trong `deploy/wazuh/minishop_rules.xml` (cách cài: file riêng, không dán vào
    `local_rules.xml`; log audit gồm cả `account_unlock`). Chỉ chú thích, luật không đổi.

## 5. Gói A: bổ sung sau rà soát "giống doanh nghiệp" (2026-12-14)

Bảng luật "đã lộ" (100212, 100221, 100232, 100205) ở report-week9 §5.

- **Khóa đến khi admin mở cho tín hiệu chắc chắn.** Trước đây mọi lần khóa tự mở sau 15 phút: KB1 kẻ tấn công có mật
  khẩu đăng nhập lại được, KB4 còn tệ hơn vì role vẫn là `admin`. Nay `/internal/lock` có `permanent`; 100212 và 100261
  khóa đến khi admin mở, 100220 (theo ngưỡng) vẫn khóa 15 phút. Số liệu đã đo không đổi.
- **Lý do khóa.** Redis lưu `{reason, rule_id, since}`; trang Quản lý user hiện ví dụ "Tài khoản bị chiếm (credential
  stuffing) · luật 100212 · lúc … · đến khi admin mở khóa". Nên chụp màn hình này cho báo cáo (thay ảnh "Quản lý user có
  nút Mở khóa" ở §3).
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

## 6. Còn lại

- [x] Hình 4.13 (§4).
- [x] **Hình 4.22**: E2E After chạy lại trên lab 17/12 đạt **78/78** (có "login khi bị khóa → 423"); thay ảnh
  (`screenshots/Hinh4.22_e2e_after_78_78.png`), chú thích "80/80" → "78/78", Bảng 4.3 dòng After 80/80 → 78/78.
- [x] Bảng 4.3 đo lại trên lab 17/12 (ảnh trong `screenshots/`): KB3b trung gian (Before + `TOKEN_ROTATION=on`)
  73/73 → **71/71** (`E2E_kb3b_trung_gian_71_71.png`); tranh chấp refresh After: bật Web Locks `[200×4]` phiên còn, tắt
  `[200, 401×4]` phiên bị khai tử, không đổi chữ (`UI_refresh_race_after.png`).
- [x] Bảng 4.3 dòng **giao diện Chrome After**: lần chạy 17/12 ra **21/22**, FAIL ở bước KB3a vì collector trên Kali
  không bật, tab `?t=` thành `chrome-error://` (`UI_after_21_22_kb3a_fail_collector_tat.png`). Đã sửa `run_ui.py`: chặn
  `**/uu-dai**` ngay trong trình duyệt test (trả trang giả), test không còn phụ thuộc Kali và token test không ra ngoài.
  Chạy lại trên lab sau khi sửa: **22/22** (`UI_after_22_22.png`; thêm 1 bước so với 21 cũ là bước KB3a), Bảng 4.3
  dòng giao diện Chrome 21/21 → 22/22.
- [x] Hình 5.20 (§4).
- [ ] Clip token/DPoP (report-week9 §3.7).
- [ ] W6.

## 7. Nhật ký

- 2026-12-14: khóa `permanent` cho 100212/100261 + lưu và hiện lý do khóa trên trang admin. Chưa cài lab.
- 2026-12-16: rà 7 clip trong `reports/Video/New/` (§2). Lab đã chạy code gói A (100212, 100221, 100270 có trong clip).
  Đủ: KB1 Before/After, KB2 Before/After, KB3b Before, KB3b chỉ rotation. KB4 Before thiếu cảnh 100261/LOCK/423. Còn
  quay: KB3a ×2, KB3b After, KB4 After, token/DPoP.
- 2026-12-16/17: quay và edit KB3b After, KB4 After (16/12), KB3a Before/After (17/12); rà từng khung các chỗ nối, sửa
  khung Win+V và khung chớp sót (§2). Đủ 10 clip KB, chỉ còn clip token/DPoP. Cắt ảnh cho báo cáo cuối kỳ vào
  `reports/Tuan10/screenshots/` (§3); chụp lại Hình 5.8 (REVOKE → LOCK) và vẽ lại Hình 2.6 (`reports/Tuan10/ve_hinh2.6.py`).
- 2026-12-17: sửa `BaoCao_CuoiKy_DACN.docx` cho khớp code tuần 9 (§4); thêm Hình 5.5, 5.6, đánh lại số hình chương 5.
- 2026-12-17: rà lại toàn bộ hình (§4): vẽ lại Hình 1.2, 3.1, 3.7; tạo lại ảnh code 4.11, 4.12, 4.18, 4.19 từ file hiện
  tại; Hình 5.19 ghép 3 ảnh `measure.py` (Before, After, KB2 After đo lại). Sửa `run_e2e.py` (423). Tạo file này,
  chuyển các mục từ 14/12 khỏi report-week9.
- 2026-12-17: thay Hình 4.13 (ảnh lab mới, sửa chú thích), vẽ lại Hình 5.20 (§4).
- 2026-12-17: E2E Before trên lab 67/67 (Bảng 4.3); sửa "327", "bảy cờ", "Referer" còn sót; rà lại 65 hình, chỉ còn Hình 4.22.
- 2026-12-17: E2E After trên lab 78/78, thay Hình 4.22 và Bảng 4.3. Mọi hình trong báo cáo đã khớp code.
- 2026-12-17: đo lại Bảng 4.3 (KB3b 71/71, tranh chấp nhiều tab đạt); UI After 21/22 do collector Kali tắt → sửa `run_ui.py` chặn `/uu-dai` trong trình duyệt test.
- 2026-12-17: UI After chạy lại với `run_ui.py` mới 22/22, sửa Bảng 4.3. Bảng 4.3 đã đo lại đủ cả 5 dòng.
- 2026-12-17: rà nội dung chữ của báo cáo với code/config, sửa 11 chỗ lệch (§4, rà lần 4).
- 2026-12-17: sửa §3.9.1, Bảng 3.8 khớp file luật; thêm Phụ lục C (decoder, luật), D (active response) (§4, rà lần 5).
- 2026-12-17: kiểm nốt các ý trong báo cáo:
  - pytest trên máy dev (`backend/.venv`) đạt **357/357**, có **45** test DPoP (khớp §4.2.4 và §4.7.1).
    3 test chạy thật `revoke_session.sh` chỉ đạt khi `python3` trỏ tới Python thật. Trên Windows `python3`
    là bản giả của Microsoft Store, nên phải tạo shim tạm; trên Linux không cần.
  - Ảnh `screenshots/AR_scripts_root_wazuh_750.png`: hai script AR trên Web Server có chủ `root:wazuh`, quyền 750,
    cùng kích thước với bản trong repo (khớp §4.5.2).
  - `chronyc tracking` trên Web Server (`screenshots/chrony_web_server.png`): System time lệch 0,00079 s, RMS offset
    0,00076 s, Leap status Normal, khớp §4.1.1 ("dưới 1 giây").
  - `chronyc tracking` trên Wazuh Server (`screenshots/chrony_wazuh_server.png`): đồng bộ theo Web Server
    (10.10.30.11, stratum 5), System time lệch 0,000016 s, Leap status Normal. Hai máy dùng để đo thời gian lệch nhau
    cỡ micro giây. Mọi ý trong báo cáo kiểm được đều đã khớp.
