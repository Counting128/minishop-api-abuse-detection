# Kết quả đánh giá Before/After

Đề tài: Phát hiện lạm dụng API và đánh cắp token dựa trên phân tích hành vi.

Tài liệu này tổng hợp kết quả đo trên lab theo tiêu chí đánh giá của đề cương (mục 7), dùng làm khung cho chương
Kết quả của báo cáo cuối kỳ.

## 1. Cách đo

- **Before:** mini shop chạy với các lỗ hổng mở (không kiểm quyền sở hữu, không whitelist trường, không xoay refresh
  token, không DPoP, module hành vi tắt). Wazuh và active response vẫn chạy.
- **After:** bật đủ các control (kiểm quyền sở hữu đơn hàng, whitelist trường khi sửa hồ sơ, xoay refresh token,
  DPoP, module phân tích hành vi) và active response (chặn IP, thu hồi token, khóa tài khoản).
- **Kẻ tấn công:** Kali (một IP). **Người dùng hợp lệ:** client-vm chạy Locust (50 user).
- **Mỗi ô 10 lượt.** Thời gian ghi **trung vị (min–max)**, đơn vị giây, tính từ lúc lượt tấn công bắt đầu (t0).
- **"Phát hiện"** = có cảnh báo Wazuh mức ≥ 10 của luật thuộc kịch bản đó trong vòng 5 phút kể từ t0.
- **"Phản ứng"** = active response chạy (chặn IP, thu hồi token hoặc khóa tài khoản), lấy từ log active response.

## 2. Bảng Before/After

| Kịch bản | Trạng thái | Thiệt hại (10 lượt) | Phát hiện | t0 → cảnh báo | t0 → phản ứng |
| --- | --- | --- | --- | --- | --- |
| KB1 Credential stuffing | Before | 5/5 tài khoản bị chiếm mỗi lượt | 0/10 | — | — |
| | After | 1 tài khoản mỗi lượt, sau đó IP bị chặn | **10/10** | 2,45 (1,5–3,21) | 2,16 (1,2–2,96), chặn IP |
| KB2 BOLA (đọc đơn hàng người khác) | Before | 20/20 đơn hàng lạ đọc được | 0/10 | — | — |
| | After | 0 đơn hàng lạ (404); invoice lộ 0 ở 9/10 lượt, 1 ở 1 lượt; tài khoản bị khóa | **10/10** | 1,54 (0,97–2,42) | 1,24 (0,68–2,13), khóa tài khoản |
| KB3b Dùng lại refresh token bị đánh cắp | Before | Dùng lại thành công 10/10 | 0/10 | — | — |
| | After | Bị từ chối 10/10 (401, DPoP), nạn nhân giữ phiên | **10/10** | 2,43 (2,31–3,05) | Không gắn (chỉ cảnh báo) |
| KB4 Mass assignment (tự nâng role) | Before | Leo quyền customer → admin 9/10 | **9/10** | 0,57 (0,26–2,03) | cùng giây với cảnh báo, khóa tài khoản |
| | After | Bị từ chối 10/10 (422), role giữ nguyên | **10/10** | 2,07 (0,29–2,23) | Không gắn (chỉ cảnh báo) |

Ở cả KB1, KB2 và KB4 Before, phản ứng chạy **trong cùng giây** với cảnh báo.

**Nhận xét:**

- **After chặn được thiệt hại ở cả 4 kịch bản và phát hiện 10/10 ở cả 4.** Before không phát hiện được KB1, KB2,
  KB3b vì module hành vi tắt nên không có sự kiện để Wazuh tương quan.
- **KB4 Before 9/10 = mọi lần leo quyền thành công đều bị phát hiện.** Lượt thứ 10 không leo quyền được vì tài khoản
  còn bị khóa từ lượt trước, nên không có sự kiện đổi role để cảnh báo. Lớp Wazuh hoạt động độc lập với các control
  của ứng dụng.
- **KB3b và KB4 After:** control của ứng dụng chặn ngay request tấn công (401, 422). Ban đầu vì bị chặn sớm nên không
  còn sự kiện mức cao nào, người vận hành không biết có người đang thử. Nhóm đã bổ sung hai sự kiện "lần thử bị chặn"
  (refresh token đã gắn khóa DPoP nhưng gửi không kèm khóa hoặc kèm khóa khác; sửa hồ sơ có trường bị cấm như `role`)
  và hai luật Wazuh mức 12, nhờ đó phát hiện 10/10. Hai luật này **chỉ cảnh báo, không gắn phản ứng**: control đã chặn
  rồi, nếu thu hồi phiên thì nạn nhân KB3b mất phiên (đúng điều DPoP tránh được), còn khóa tài khoản vì một request bị
  422 là quá tay.

## 3. Diễn biến một lượt tiêu biểu

Lượt tiêu biểu là lượt có thời gian t0 → cảnh báo gần trung vị nhất. Một số mốc chỉ ghi được tới giây nên ghi dạng
khoảng "a–b" (mốc thật nằm trong khoảng đó).

**KB1 Credential stuffing, After**

| Giây kể từ t0 | Diễn biến |
| --- | --- |
| 0,00 | Kali bắt đầu thử đăng nhập bằng danh sách tài khoản lộ |
| 0,22 | Ứng dụng ghi sự kiện đăng nhập sai đầu tiên (username không tồn tại) |
| 1,40 | Luật credential stuffing vượt ngưỡng: đủ 8 username không tồn tại khác nhau trong 600 s |
| 3,08 | Wazuh ra cảnh báo mức 10 |
| 3,08–3,82 | Active response chặn IP; mọi request sau đó của Kali bị 403 (477 request tới hết lượt) |
| 29,10 | Script tấn công kết thúc |

**KB2 BOLA, After**

| Giây kể từ t0 | Diễn biến |
| --- | --- |
| 0,00 | Kali đăng nhập bằng tài khoản customer, bắt đầu duyệt mã đơn hàng |
| 0,19–1,19 | Ứng dụng từ chối đọc đơn hàng không thuộc user (404) |
| 0,68 | Lần truy cập đơn lạ thứ 5 trong 300 s làm luật BOLA vượt ngưỡng |
| 1,49 | Wazuh ra cảnh báo mức 10 |
| 1,49–2,19 | Active response khóa tài khoản (kèm thu hồi token); từ đây mọi request và mọi lần đăng nhập lại đều 401 |
| 6,78 | Script tấn công kết thúc, không lấy được invoice nào |

**KB3b Dùng lại refresh token bị đánh cắp, After**

| Giây kể từ t0 | Diễn biến |
| --- | --- |
| 0,00 | Nạn nhân đăng nhập (refresh token gắn khóa DPoP của trình duyệt nạn nhân) |
| 2,19–3,19 | Kali dùng refresh token đánh cắp, ứng dụng từ chối (401) vì không có khóa DPoP đúng |
| 2,23 | Ứng dụng ghi sự kiện "refresh token dùng từ máy khác" |
| 2,29 | Script tấn công kết thúc |
| 2,46 | Wazuh ra cảnh báo mức 12 |

**KB4 Mass assignment, After**

| Giây kể từ t0 | Diễn biến |
| --- | --- |
| 0,00 | Kali đăng nhập bằng tài khoản customer |
| 0,00–0,87 | Kali gửi sửa hồ sơ kèm `role=admin`, ứng dụng từ chối (422) |
| 0,24 | Ứng dụng ghi sự kiện "thử sửa trường bị cấm" |
| 0,27 | Script tấn công kết thúc |
| 2,14 | Wazuh ra cảnh báo mức 12 |

**KB4 Mass assignment, Before**

| Giây kể từ t0 | Diễn biến |
| --- | --- |
| 0,00 | Kali đăng nhập bằng tài khoản customer |
| 0,23 | Sửa hồ sơ kèm `role=admin` thành công (200), ứng dụng ghi sự kiện đổi role |
| 0,30 | Script tấn công kết thúc (đã là admin) |
| 0,57 | Wazuh ra cảnh báo mức 12 |
| 0,57–1,07 | Active response khóa tài khoản |

## 4. Báo nhầm (false positive)

Bật đủ After và active response, client-vm chạy Locust 50 user trong khoảng 11 phút với hành vi dễ bị nhầm: gõ sai
mật khẩu 10% số lần đăng nhập và đăng nhập lại nhiều lần. Kali không chạy gì.

| Chỉ số | Kết quả |
| --- | --- |
| Request hợp lệ | 12.007 (Locust: 0 lỗi) |
| Request hợp lệ bị chặn IP (403) | **0** |
| Request bị giới hạn tốc độ (429) | **0** |
| Cảnh báo mức ≥ 10 (báo nhầm) | **0** |
| Active response chạy nhầm | **0** |
| Cảnh báo mức thấp | 8 lần luật "10+ đăng nhập sai trong 2 phút từ một IP" (mức 8) |

8 cảnh báo mức thấp là báo nhầm đã biết: 50 user đi ra cùng một IP (giống NAT văn phòng) nên tổng số lần gõ sai vượt
ngưỡng. Vì luật này **không** gắn active response nên không có người dùng nào bị chặn. Nếu gắn, toàn bộ 50 user đã bị
chặn 15 phút. Đây là lý do phát hiện credential stuffing dựa trên **số username không tồn tại khác nhau**, không dựa
trên số lần đăng nhập sai.

## 5. Bỏ sót (false negative) và thiệt hại còn lại

| Trường hợp | Mô tả | Lý do |
| --- | --- | --- |
| KB1 After mất 1 tài khoản mỗi lượt | Tài khoản đúng nằm trong 8 lần thử đầu, trước khi vượt ngưỡng | Giới hạn của phát hiện theo ngưỡng: cần đủ dấu hiệu mới kết luận được |
| KB2 After: endpoint hóa đơn bỏ quên kiểm quyền | `/api/orders/{id}/invoice` cố ý không kiểm quyền ở cả hai trạng thái. Khi chỉ **thu hồi token**, kẻ tấn công (user hợp lệ, có mật khẩu của chính mình) đăng nhập lại và đọc được 17–20 invoice mỗi lượt. Nhóm đã đổi phản ứng sang **khóa tài khoản**: còn 0 invoice ở 9/10 lượt, 1 invoice ở 1 lượt (request đó chạy trước khi lệnh khóa kịp có hiệu lực) | Minh họa phòng thủ nhiều lớp: lớp code bị vượt thì lớp giám sát phát hiện và khóa. Vẫn còn khoảng hở ~1–2 s giữa sự kiện và cảnh báo, nên kiểm quyền vẫn phải làm ở mọi endpoint |
| KB4 Before: khóa sau khi đã thành admin | Phát hiện dựa trên sự kiện đổi role đã xảy ra | Không có control ở ứng dụng thì giám sát chỉ rút ngắn thời gian kẻ tấn công giữ quyền, không ngăn được |
| KB3b, KB4 After: cảnh báo đến sau khi tấn công kết thúc | Script chạy dưới 3 s, cảnh báo đến sau 2–3 s | Không gây thiệt hại vì control đã chặn; cảnh báo chỉ để người vận hành biết |

## 6. Chi phí hiệu năng (độ trễ p95)

Locust trên client-vm, 50 user, 5 phút mỗi lượt, 3 lượt mỗi trạng thái, không có tấn công chạy song song, 0 lỗi.
p95 (ms), trung vị (min–max) qua 3 lượt.

| Endpoint | Before | After | Chênh |
| --- | --- | --- | --- |
| **Toàn bộ** | 19 (17–20) | 22 (18–23) | **+3 ms (+15,8%)** |
| GET /api/products | 8 (8–9) | 9 (9–9) | +1 ms |
| GET /api/me | 10 (10–11) | 13 (13–15) | +3 ms |
| GET /api/orders/{id} | 16 (15–19) | 20 (19–21) | +4 ms |
| GET /api/me/orders | 19 (18–20) | 23 (22–24) | +4 ms |
| POST /auth/login | 630 (570–700) | 790 (640–930) | +160 ms |
| POST /auth/refresh | 35 (29–50) | 16 (15–21) | −19 ms |

- Các API đọc dữ liệu chậm thêm **1–4 ms** ở p95, do kiểm DPoP proof, kiểm quyền sở hữu và ghi sự kiện hành vi.
- Số của `/auth/login` **nhiễu**: mỗi lượt chỉ có khoảng 50 request đăng nhập, khoảng min–max hai bên chồng nhau, và
  đăng nhập vốn chậm (~0,5 s) vì băm mật khẩu.
- `/auth/refresh` ở After có p95 thấp hơn Before nhưng **không phải After nhanh hơn**: Before làm ít việc hơn (không kiểm
  DPoP, không xoay token) và trung vị đúng như vậy (Before 7–8 ms, After 9 ms). Chênh lệch p95 do khoảng 3% request
  refresh ở Before bị chậm trên 50 ms (đo ở Nginx, rải đều suốt lượt đo), trong khi After chỉ 0,5%. Nhóm không tìm
  được nguyên nhân trong log nên coi đây là nhiễu của môi trường và dùng trung vị khi so sánh endpoint này.

## 7. Giới hạn và đánh đổi

- **Phát hiện theo ngưỡng** luôn để lọt vài request đầu (KB1 mất 1 tài khoản). Hạ ngưỡng sẽ tăng báo nhầm sau NAT.
- **Wazuh ra cảnh báo chậm khoảng 1–2 s** sau sự kiện vì đọc log theo lô. Với tấn công rất nhanh (KB3b, KB4 dưới 3 s),
  cảnh báo đến khi tấn công đã xong. Vì vậy chặn tức thời phải là việc của control trong ứng dụng; giám sát bổ sung
  cho control, không thay được.
- **Log của Nginx và active response chỉ ghi tới giây**, nên thời gian phản ứng chỉ chính xác tới 1 s.
- **Hai luật cảnh báo lần thử bị chặn không gắn phản ứng** (đánh đổi đã nêu ở mục 2).
- **Lab chỉ có một IP tấn công và một IP người dùng.** Chưa đánh giá tấn công phân tán nhiều IP (chặn theo IP sẽ yếu
  hơn), chưa đánh giá trường hợp kẻ tấn công cố tình đi chậm dưới ngưỡng.
- **Thu hồi token không ngăn được kẻ tấn công có mật khẩu** (KB2: đăng nhập lại và đọc tiếp invoice), nên nhóm đổi
  phản ứng của luật BOLA sang khóa tài khoản 15 phút. Đổi lại có nguy cơ khóa nhầm người dùng thật, nhưng lượt đo báo
  nhầm ở mục 4 không có cảnh báo BOLA nào.
- **Cảnh báo lặp khi đăng nhập vào tài khoản đã khóa:** mỗi lần thử sinh một cảnh báo mức 10 (KB2: khoảng 26 cảnh báo
  mỗi lượt). Có ích để biết kẻ tấn công vẫn đang cố, nhưng làm ồn màn hình cảnh báo; nên gộp theo tần suất.
- **Chặn IP sau NAT:** nếu kẻ tấn công dùng chung IP với người dùng hợp lệ, chặn IP sẽ chặn cả người dùng hợp lệ trong
  15 phút.
