# Script thuyết minh video demo tuần 8 – Phần After

Tổng thời lượng khoảng 5 phút (~820 từ, đọc tốc độ vừa). Mốc thời gian (mm:ss) tính **trong từng clip** ở `reports/Video`. Dòng "Dựng" là việc cần làm khi ghép, không đọc thành tiếng.

| # | Nội dung | Clip / đoạn dùng | Thời lượng |
| --- | --- | --- | --- |
| 1 | Trạng thái After | Trang thai AFTER, 0:00–0:15 | 0:15 |
| 2 | Slide Token Rotation và DPoP | Slide | 1:10 |
| 3 | KB1 After | KB1 Credential stuffing AFTER, 0:09–0:20 và 0:40–1:04 | 0:35 |
| 4 | KB2 After | KB2 BOLA AFTER, 0:04–0:24 | 0:20 |
| 5 | KB3a After | KB3a Token lo qua Referer AFTER, 0:04–0:10 và 0:26–0:46 | 0:26 |
| 6 | KB3b After | KB3b Dung lai refresh token AFTER, 0:02–0:27 | 0:25 |
| 7 | KB4 After | Mass assignment AFTER, 0:00–0:14 | 0:14 |
| 8 | Slide đếm hành vi, luật và active response | Slide 11 và 12 | 0:50 |
| 9 | Slide giới hạn và kết luận | Slide | 0:20 |
| | **Tổng** | | **~5:00–5:20** |

## 1. Trạng thái After (0:15)

Clip: Trang thai AFTER.

- **0:00** – Ở trạng thái After, nhóm đảo lại cả bảy cờ trong file .env. Năm cờ control được bật: OBJECT_AUTHZ kiểm quyền sở hữu đơn hàng, PROPERTY_AUTHZ giới hạn trường được sửa, TOKEN_ROTATION xoay vòng refresh token, DPOP gắn token với khóa của client, và BEHAVIOR_MODULE đếm hành vi để gửi về Wazuh.
- **0:09** – Hai cờ lỗ hổng được tắt. TRUST_ANY_XFF=off nên kẻ tấn công không giả IP qua X-Forwarded-For được nữa. TOKEN_IN_URL=off nên token không còn nằm trên URL và không lọt ra ngoài qua Referer.

## 2. Slide – Token Rotation và DPoP (1:10)

- **Hai loại token.** Access token sống ngắn, đi kèm từng request. Refresh token sống lâu hơn, nằm trong cookie, chỉ dùng để xin access token mới khi cái cũ hết hạn.
- **Token Rotation.** Có thể hình dung refresh token như một tấm vé chỉ dùng được một lần. Mỗi lần refresh, máy chủ đánh dấu vé cũ là đã dùng và đưa một vé mới thuộc cùng một chuỗi vé. Nếu có ai đưa lại một vé đã dùng rồi, máy chủ biết đang có hai người cùng giữ một vé nhưng không biết ai là người thật, nên hủy luôn cả chuỗi, kể cả các access token đã cấp từ chuỗi đó. Việc hủy xảy ra ngay trong request, không cần chờ Wazuh. Cách này bắt được kẻ trộm, nhưng người dùng thật cũng bị đăng xuất theo.
- **DPoP.** Token giờ không còn là tấm vé ai cầm cũng dùng được, mà giống thẻ ngân hàng cần thêm mã PIN. Lúc đăng nhập, trình duyệt tự tạo một cặp khóa: khóa riêng nằm lại trong trình duyệt và không lấy ra được, khóa công khai gửi lên máy chủ. Máy chủ ghi dấu vân tay của khóa vào token, nên token gắn chặt với đúng trình duyệt đó.
- **Mỗi request ký một lần.** Trình duyệt ký một tờ xác nhận nhỏ, ghi rõ phương thức, đường dẫn, thời điểm và token đang dùng. Tờ này chỉ dùng được một lần, cho đúng request đó, trong vài giây. Đây là chữ ký chứ không phải mã hóa: ai cũng đọc được nội dung, nhưng không ai giả được nếu không có khóa riêng. Kẻ tấn công lấy được token mà không có khóa thì token cũng vô dụng.
- **Hai cái đi cùng nhau.** Máy chủ kiểm chữ ký DPoP trước, rồi mới tới bước xoay vé. Kẻ tấn công cầm cookie bị lộ nhưng không có khóa nên bị chặn ngay từ cửa, chưa kịp làm hủy chuỗi vé. Nhờ vậy người dùng thật vẫn dùng tiếp bình thường, còn lần thử đó vẫn được ghi log để Wazuh cảnh báo.
- **Lưu ý.** DPoP chỉ bảo vệ token bị đánh cắp. Với KB1, KB2 và KB4, kẻ tấn công dùng chính tài khoản của mình nên tự tạo được khóa. Vì vậy script After đều chạy kèm DPoP, để cho thấy các kịch bản này bị chặn bởi lớp bảo vệ khác.

## 3. KB1 Credential stuffing After (0:35)

Clip: KB1 Credential stuffing AFTER. Dựng: cắt 0:00–0:09 và 0:20–0:40 (đoạn 403 lặp lại).

- **0:09** – Chạy lại script với cùng 500 cặp tài khoản như Before. Vài request đầu trả 401 như bình thường.
- **0:15** – Từ khoảng request thứ 16, mọi request trả 403. Module hành vi đếm số tên đăng nhập không tồn tại từ cùng một IP, vượt ngưỡng thì Wazuh khớp luật 100210 và chặn IP của Kali tại Nginx.
- **0:42** – Kết quả chỉ còn 1 tài khoản bị chiếm thay vì 5, vì tài khoản đó nằm trong vài request trước khi chạm ngưỡng.
- **0:48** – Tab log có dòng ADD chặn 192.168.50.10. Qua 10 lượt đo, tỷ lệ phát hiện là 10/10, cảnh báo đến sau khoảng 2,5 giây và IP bị chặn ngay trong cùng giây.

## 4. KB2 BOLA After (0:20)

Clip: KB2 BOLA AFTER. Dựng: cắt 0:00–0:04 và sau 0:24.

- **0:04** – Các đơn của người khác giờ trả 404, vì OBJECT_AUTHZ so sánh chủ đơn với người gọi.
- **0:06** – Sau vài request, script nhận 401. Wazuh khớp luật 100220 và khóa tài khoản kèm thu hồi toàn bộ token.
- **0:12** – Hóa đơn lấy được là 0.
- **0:16** – Tab log có dòng LOCK rule 100220, cảnh báo đến sau khoảng 1,5 giây.

## 5. KB3a Token lộ qua Referer After (0:26)

Clip: KB3a Token lo qua Referer AFTER. Dựng: chỉ giữ 0:04–0:10 và 0:26–0:46.

- **0:04** – Máy thu thập trên Kali vẫn chạy như ở Before.
- **0:26** – Lần này không lấy được access token để gắn lên URL như trước.
- **0:36** – Trang báo không có token trên URL và Referer không mang gì. Máy thu thập không nhận được token để phát lại. KB3a cố ý không có cảnh báo, vì rò rỉ diễn ra giữa trình duyệt và máy kẻ tấn công, nên cách xử lý là bỏ hẳn nguyên nhân.

> Cần kiểm lại trước khi thu âm: nếu lỗi KeyError ở 0:26 là do DPOP=on làm login không kèm proof bị 401, nên nói thêm một câu cho rõ.

## 6. KB3b Dùng lại refresh token After (0:25)

Clip: KB3b Dung lai refresh token AFTER. Dựng: cắt 0:00–0:02.

- **0:02** – Nạn nhân giữ khóa DPoP riêng, refresh token gắn với khóa đó.
- **0:12** – Khi nạn nhân refresh, cookie đổi sang giá trị mới, cho thấy Token Rotation đang hoạt động: vé cũ đã bị đánh dấu là dùng rồi.
- **0:16** – Kẻ tấn công phát lại cookie cũ nhưng không có khóa riêng để ký, nên bị chặn 401 ngay ở bước kiểm DPoP, trước cả bước xoay vé.
- **0:20** – Nạn nhân vẫn dùng tiếp bình thường, chuỗi token không bị hủy. Wazuh ghi nhận lần thử này bằng luật 100231 mức 12, chỉ cảnh báo để không làm nạn nhân mất phiên.

## 7. KB4 Mass assignment After (0:14)

Clip: Mass assignment AFTER. Dựng: chỉ giữ 0:00–0:14 (phần Dashboard phía sau là của KB4 Before).

- **0:00** – Script gửi lại PATCH /api/me kèm role=admin.
- **0:04** – Máy chủ trả 422, trường role bị từ chối và vai trò vẫn là customer. Việc chặn xảy ra ngay trong request, không cần chờ Wazuh.
- **0:08** – Không có dòng LOCK mới vì không còn leo quyền. Wazuh chỉ cảnh báo lần thử này bằng luật 100262. Dòng INFO lúc 15:30:22 cho thấy IP của KB1 đã tự được gỡ chặn đúng sau 900 giây.

## 8. Slide – Đếm hành vi, luật và active response (0:50)

- **Module đếm hành vi.** Đây là phần "phân tích hành vi" của đề tài. Module này không chặn gì, chỉ đếm và ghi log. Nó đếm theo cửa sổ trượt trong Redis: mỗi hành vi đáng ngờ được ghi kèm thời điểm, cái nào cũ hơn cửa sổ thì bỏ, còn lại bao nhiêu là con số hiện tại.
- **KB1.** Đếm theo IP số tên đăng nhập **không tồn tại** khác nhau. Từ 8 tên trong 10 phút thì ghi sự kiện stuffing_suspect. Sai mật khẩu không tính, vì nhiều người thật dùng chung một mạng gõ nhầm sẽ gây báo nhầm.
- **KB2.** Đếm theo tài khoản số đơn hàng **của người khác** đã thử mở, kể cả khi đã bị trả 404. Từ 5 đơn trong 5 phút thì ghi bola_suspect. Nhóm đếm theo tài khoản chứ không theo token, vì nếu đếm theo token thì kẻ tấn công chỉ cần refresh là bộ đếm về 0.
- **KB3b và KB4 không cần đếm.** Dùng lại refresh token hay tự đổi role thì một lần đã là bằng chứng.
- **Wazuh.** Wazuh đọc log JSON đó, khớp luật thành cảnh báo và chạy active response ngược lại máy chủ. Nhóm gắn phản ứng theo mã luật để tránh phản ứng nhầm.

| Luật | Mức | KB | Phản ứng |
| --- | --- | --- | --- |
| 100210 | 10 | KB1 | Chặn IP 900 giây |
| 100220 | 10 | KB2 | Khóa tài khoản, thu hồi token |
| 100230 / 100231 | 12 | KB3b | Chỉ cảnh báo |
| 100261 | 12 | KB4 | Khóa tài khoản 900 giây |
| 100262 | 12 | KB4 | Chỉ cảnh báo |

Lời nói: Các luật chỉ cảnh báo là những trường hợp control đã chặn xong, hoặc nếu phản ứng sẽ làm hại chính nạn nhân.

## 9. Slide – Giới hạn và kết luận (0:20)

- Phát hiện theo ngưỡng vẫn để lọt vài request đầu, như một tài khoản ở KB1.
- Wazuh chậm khoảng 1 đến 2 giây, nên chặn tức thời phải dựa vào control trong ứng dụng.
- KB3a không có tín hiệu hành vi để cảnh báo, và lab chỉ có một IP tấn công.
- Kết luận: ở After, control trong ứng dụng chặn thiệt hại ngay từ request đầu, còn Wazuh và active response giúp phát hiện và ngăn kẻ tấn công tiếp tục.

## Phụ lục – Nếu bị hỏi thêm (không đọc trong video)

- **DPoP có mã hóa không?** Không. DPoP là chữ ký số. Token và tờ xác nhận (DPoP proof) chỉ là base64url, đọc được, nhưng sửa hay giả thì chữ ký sai.
- **Khóa là gì, sinh ở đâu?** Cặp khóa ECDSA P-256. Trình duyệt sinh bằng WebCrypto với extractable=false, lưu trong IndexedDB để F5 không mất. Script Python sinh bằng common/dpop.py.
- **Ký nội dung gì?** Proof là một JWT nhỏ. Header có typ=dpop+jwt, alg=ES256 và khóa công khai. Payload có jti ngẫu nhiên, htm (method), htu (URL không query), iat (thời điểm) và ath (SHA-256 của access token). Trình duyệt ký chuỗi header.payload bằng khóa riêng.
- **Máy chủ kiểm những gì?** Đúng typ/alg, khóa công khai hợp lệ, chữ ký đúng, method và URL khớp, iat còn trong cửa sổ thời gian, ath khớp token, jti chưa dùng (lưu ở Redis), và dấu vân tay khóa (jkt) khớp cnf.jkt trong token. Sai một bước là 401.
- **Nếu bị XSS thì sao?** Mã độc dùng được khóa để ký khi trang còn mở, nhưng không đọc ra được khóa riêng, nên không mang token sang máy khác dùng được.
- **Sao không chỉ dùng Token Rotation?** Rotation chỉ phát hiện sau khi vé bị dùng lại, và phải hủy cả chuỗi nên nạn nhân bị đăng xuất. DPoP chặn từ đầu mà không ảnh hưởng nạn nhân. Rotation vẫn giữ làm lớp dự phòng khi kẻ tấn công lấy được cả khóa.
- **Module đếm hành vi có chặn không?** Không. Nó chỉ đếm và ghi log, việc chặn do Wazuh và active response làm. Redis lỗi thì module bỏ qua lần đếm đó chứ không làm hỏng request. Mỗi bộ đếm chỉ ghi một sự kiện mỗi cửa sổ để không làm ngập log.
- **Kẻ tấn công rải nhiều IP thì sao?** Có thêm bộ đếm tổng số lần đăng nhập sai trên toàn hệ thống: từ 50 lần trong 60 giây thì ghi login_fail_global. Sự kiện này chỉ cảnh báo, không chặn IP, vì không có IP cụ thể để chặn.

