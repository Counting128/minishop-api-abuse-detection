# Kịch bản nói – báo cáo tuần 5–6 (2 người, ~13 phút)

| Phần               | Người | Ảnh     | Thời gian |
| ------------------ | ----- | ------- | --------- |
| 1. Hệ thống        | Thiện | 01 – 03 | ~3 phút   |
| 2. 4 kịch bản      | Bảo   | 04 – 24 | ~7 phút   |
| 3. Locust + ngưỡng | Bảo   | 25 – 26 | ~1,5 phút |
| 4. Tự lách + kết   | Thiện | 27 – 29 | ~2 phút   |

Mỗi KB có **1 ảnh sơ đồ** (05, 09, 13, 17, 21) để **kể chuyện**, rồi tới ảnh terminal để **chứng minh** là chạy thật. Ở ảnh terminal chỉ cần chỉ đúng một dòng, đừng giải thích lại.
Thiếu giờ thì bỏ ảnh **14** và **19** (sơ đồ đã nói đủ), tiết kiệm khoảng 1 phút.

---

## PHẦN 1 – Thiện (gợi ý, Thiện tự chỉnh)

**01 · Sơ đồ mạng.** "Lab có 4 máy ảo. Kali là máy tấn công, Client giả lập người dùng thật, hai máy này ở mạng External. Web Server chạy web bán hàng, chỉ mở đúng cổng 443. Wazuh Server nằm ở mạng riêng, từ ngoài không vào được. Web Server gửi log sang Wazuh để phát hiện tấn công."

**02 · Luồng request.** "Mỗi thao tác của người dùng đi qua Nginx, tới FastAPI, rồi xuống database. Bước nào cũng ghi log, Wazuh đọc log đó."

**03 · 4 cổng.** "Request phải qua 4 cổng: xác thực, phân quyền, lọc dữ liệu, quyền sở hữu. Nhóm cố ý để lỗ hổng ở vài cổng. Phần tiếp theo Bảo sẽ cho cô thấy hacker lợi dụng chúng thế nào."

---

## PHẦN 2 – Bảo: 4 kịch bản

**04 · Tổng quan.** "Dạ, phần em hơi 'phản diện' chút: em đóng vai hacker. Em có 4 kịch bản: thử mật khẩu bị lộ, xem trộm đơn người khác, trộm token (cô cứ hiểu token là vé vào cửa), và tự phong admin. Kịch bản nào em cũng chạy cùng một script hai lần: Before là web còn lỗ hổng, After là đã bật bảo vệ. So hai kết quả là thấy bảo vệ có ăn thua không."

**05 · KB1 sơ đồ.** "Nhiều người xài một mật khẩu cho mọi trang. Trang nào bị hack là danh sách tài khoản, mật khẩu bị tung lên mạng, hacker lấy ra thử ở shop mình, mỗi tài khoản đúng một lần.

Cái khó là nhìn từng lần đăng nhập thì hacker y hệt người thật, mà lúc dính thì mật khẩu đúng thật. Khác nhau chỉ lộ ra khi nhìn cả đợt: người thật chỉ đăng nhập tài khoản của mình, có sai thì hay sai mật khẩu. Còn hacker thì một máy thử hàng trăm username, đa số không tồn tại trong shop. Hệ thống đếm đúng điểm khác biệt đó.

Before thì mất 5 tài khoản mà không ai biết. After thì Wazuh báo động, nhưng vẫn mất 5, vì mật khẩu đúng thì không có cớ từ chối. Phát hiện mới là báo động, tự động chặn IP nhóm làm ở tuần 7."

**06 · KB1 Before.** "Đây là chạy thật trên lab: 500 cặp, dòng cuối 'Thành công: 5', chưa tới một phút rưỡi, và không có cảnh báo nào."

**07 → 08 · KB1 After.** "Cùng script đó chạy ở After: vẫn 'Thành công: 5'. Nhưng lần này Wazuh có 2 cảnh báo mức 10: một cái là '8 username không tồn tại' từ cùng một IP, một cái là quá 50 lần đăng nhập sai trong 60 giây. Tức là hệ thống đã thấy, chỉ là chưa tự chặn."

**09 · KB2 sơ đồ.** "Giống sửa số thẻ tủ đồ từ 5 thành 6 rồi mở được tủ người khác. Em đăng nhập tài khoản thật của mình, rồi đổi số đơn trên đường dẫn. Server có hỏi 'đăng nhập chưa', nhưng Before quên hỏi 'đơn này có phải của bạn không'."

**10 → 11 · KB2 chạy thật.** "Before: 'Tìm thấy: 20', đọc sạch 20 đơn kèm tổng tiền. After: đơn lạ trả 404 như không tồn tại. Đơn duy nhất còn đọc được là đơn của chính em."

**12 · KB2 After, endpoint hóa đơn.** "Nhưng em cố ý để một endpoint bên cạnh là `/invoice` không kiểm quyền, để minh họa lỗi rất hay gặp: sửa một chỗ mà quên chỗ bên cạnh. Ở đây vẫn lộ 20 hóa đơn, có cả địa chỉ nhà. Bù lại, Wazuh vẫn bắt được đợt dò này, vì bộ đếm tính cả hai endpoint."

**13 · KB3a sơ đồ.** "Hai cách trộm vé. Cách một: nạn nhân mở link chia sẻ đơn hàng có token nằm sẵn trên link. Trang web ngoài đời hay nhúng ảnh từ chỗ khác, kiểu ảnh quảng cáo, ảnh người dùng đăng, hay ảnh đếm lượt xem. Trong lab em mô phỏng bằng một ảnh 1×1 pixel, gần như vô hình, lấy từ máy hacker. Khi tải ảnh, trình duyệt tự gửi kèm 'tôi đang ở trang nào', tức gửi luôn cả đường link có token. Nạn nhân không bấm gì thêm."

**14 → 15 → 16 · KB3a chạy thật.** "Đây là trang nạn nhân mở. Before: máy hacker 'LẤY ĐƯỢC access_token', vào được hồ sơ bạn vy. After: chỉ nhận được địa chỉ trang chủ, không còn token."

**17 · KB3b sơ đồ.** "Cách hai: có vé ngắn hạn 5 phút để vào cửa, và vé dài hạn để đổi vé mới. Hacker trộm vé dài hạn rồi đem vé cũ đi đổi. Before thì vào được. Bật vé dùng một lần: vé cũ bị dùng lại là server biết có trộm, hủy cả phiên, nhưng nạn nhân cũng bị đăng xuất. Bật thêm DPoP. DPoP hiểu đơn giản là vé phải kèm chữ ký của chủ: lúc đăng nhập, trình duyệt của nạn nhân tự tạo một chìa khóa bí mật, cất trong máy, không bao giờ gửi đi. Vé server cấp được gắn với chìa khóa đó, và mỗi lần dùng vé, trình duyệt phải ký kèm một chữ ký mới bằng chìa khóa này. Hacker trộm được vé nhưng không có chìa khóa nên không ký được, bị chặn ngay từ cửa, còn nạn nhân thì vẫn dùng bình thường."

**18 → 19 → 20 · KB3b chạy thật.** "Ba nấc đúng như sơ đồ: 'REUSE THÀNH CÔNG', rồi 'REUSE BỊ CHẶN' và cả phiên bị hủy, rồi DPoP chặn mà nạn nhân vẫn refresh bình thường."

**21 · KB4 sơ đồ.** "Giống điền đơn sửa hồ sơ rồi tự ghi thêm 'chức vụ: giám đốc'. Em gửi sửa hồ sơ kèm 'role: admin'. Before server nhận tất cả, After chỉ nhận họ tên với email."

**22 → 23 · KB4 chạy thật.** "Before: 'customer → admin' chỉ bằng một request. After: 422, vẫn là customer."

**24 · Chốt 4 KB.** "Tóm lại: KB2, KB3, KB4 có lớp chặn chắc chắn, trừ endpoint hóa đơn em cố ý để mở. KB1 thì mật khẩu đúng nên chỉ dựa được vào phát hiện. Đây là Wazuh bắt được KB1 và KB2, mức 10. Nhưng em lại hỏi ngược: có bắt nhầm người tốt không?"

---

## PHẦN 3 – Bảo: Locust + ngưỡng

**25 · Locust.** "Hệ thống nghi một IP là hacker khi IP đó thử nhiều username không tồn tại trong 10 phút. Mà người thật cũng gõ nhầm username, cả trăm người chung một mạng thì cộng lại cũng nhiều. Nên em không tự đặt số cho đẹp, mà dùng Locust giả lập 50 người dùng thật, có gõ nhầm, chạy 1 tiếng: hơn 57 nghìn request, 0 lỗi. Rồi xem mỗi ngưỡng có báo nhầm không."

**26 · Ngưỡng.** "Ngưỡng 5 bắt sớm nhất nhưng báo nhầm người thật, loại. Ngưỡng 8 hết báo nhầm, đổi lại tới lần thử thứ 10 mới báo, lúc đó mất 1 tài khoản. Ngưỡng 10 không cứu thêm được gì mà dễ lách hơn. Nên em chốt 8. Giới hạn là lúc đông người đăng nhập dồn thì vẫn có thể báo nhầm, và hacker vẫn lách được. Phần lách Thiện nói tiếp ạ."

---

## PHẦN 4 – Thiện (gợi ý)

**27 → 28 · Tự lách.** "Nhóm tự đóng vai hacker khôn hơn: dò đơn thật chậm, 80 giây một đơn. Wazuh không thấy gì. Vậy tầng phát hiện lách được."

**29 · Lách được thì còn gì chặn.** "Nhưng KB2, KB3, KB4 vẫn bị chặn dù Wazuh không thấy, thiệt hại bằng 0, trừ endpoint hóa đơn cố ý để mở. Riêng KB1 không có lớp chặn chắc chắn. Kết luận của nhóm: phát hiện không phải là ngăn chặn. Tuần 7 nhóm làm phản ứng tự động, chặn IP và thu hồi phiên. Tuần 8–9 đo số liệu chính thức. Em xin hết ạ."

---

## Nếu cô hỏi

- **Sao không khóa tài khoản sau 5 lần sai?** KB1 mỗi tài khoản chỉ thử 1 lần nên khóa theo tài khoản không bắt được. Khóa còn bị lợi dụng để khóa tài khoản người khác.
- **Số 8 ở đâu ra?** Đo bằng Locust 1 tiếng, 8 là mức thấp nhất không báo nhầm người thật.
- **Sao không đếm sai mật khẩu?** Người thật hay quên mật khẩu. Đếm vào thì cả công ty chung mạng bị coi là hacker.
- **Sao trang lại tải ảnh từ máy hacker?** Trang web thật nhúng ảnh, script từ chỗ khác rất thường (quảng cáo, thống kê, ảnh người dùng đăng). Trình duyệt cho tải ảnh từ bất kỳ đâu, và mặc định gửi kèm trang đang mở. Ở Before, Nginx đặt chính sách `Referrer-Policy: unsafe-url` cho trang này nên gửi nguyên đường link, kể cả token. Trang nạn nhân trong lab do nhóm tự viết để mô phỏng.
- **DPoP khác gì token thường?** Token thường ai cầm cũng dùng được. DPoP gắn token với chìa khóa bí mật trong máy chủ tài khoản, mỗi request phải có chữ ký bằng chìa khóa đó, nên token bị trộm cũng vô dụng.
- **Sao lại cố ý để `/invoice` lộ?** Để minh họa lỗi thật hay gặp: sửa endpoint chính nhưng quên endpoint phụ trả cùng dữ liệu. Code có đánh dấu `INTENTIONAL-VULN (KB2 variant)`. Nó cũng cho thấy giá trị của tầng phát hiện: chỗ lớp chặn bỏ sót thì Wazuh vẫn báo.
- **Phát hiện rồi sao vẫn mất tài khoản?** Phát hiện mới là báo động. Tự động chặn là việc tuần 7.
