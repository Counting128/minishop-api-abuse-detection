# Thiết kế token (access, refresh, rotation, DPoP, thu hồi)

Nguồn quyết định: CLAUDE.md §6 (endpoint internal), §7, §15.1, §15.3–§15.7, §15.11.
Cài đặt: `backend/app/security.py`, `backend/app/auth.py`, `common/dpop.py`.

## 1. Access token

- JWT ký **ES256** (cùng họ khóa với DPoP cho nhất quán; cặp khóa EC đặt trong file, đường dẫn lấy từ `.env`), sống 5 phút.
- Claims: `sub` (user_id), `jti` (token_id), `iat`, `exp`, và `cnf.jkt` khi bật DPoP.
- Trả về trong body; frontend giữ trong bộ nhớ.

## 2. Refresh token

- Chuỗi ngẫu nhiên (không phải JWT), sống `REFRESH_TOKEN_TTL_S=86400` (1 ngày), lưu dạng hash trong Redis kèm `family_id` và `user_id`.
- Cookie `HttpOnly; Secure; SameSite=Strict; Path=/auth` — §15.3 đổi từ `Path=/auth/refresh` để cookie đến được cả `/auth/refresh` và `/auth/logout`.
- `POST /auth/logout` **luôn** thu hồi cả family của refresh token, bất kể `TOKEN_ROTATION` on/off, rồi xóa cookie (§15.3).

## 3. Rotation (RFC 9700 §4.14.2)

- Mỗi lần refresh cấp token mới, token cũ bị vô hiệu nhưng vẫn nhớ quan hệ. Nếu token đã vô hiệu bị dùng lại: **API tự thu hồi cả family ngay** (cơ chế ngăn chặn, không chờ Wazuh) và ghi sự kiện `refresh_reuse`.
- **Before** (`TOKEN_ROTATION=off`): refresh token dùng lại được cho tới hết TTL 24h (không phát hiện tái sử dụng) — đúng tinh thần mốc so sánh (§15.6).
- **Cài đặt** (`auth.refresh`, `security.mark_refresh_used`):
  - Token cũ (`rt:{sha256}`) **không bị xóa** khi xoay, để lần dùng lại sau còn tra được family. "Đã dùng" đánh dấu bằng
    key riêng `rt_used:{sha256}` đặt bằng `SET NX` (nguyên tử): hai refresh song song cùng token thì đúng một cái thắng.
  - Token mới nhận TTL đầy đủ 24h (phiên trượt theo hoạt động); cùng `family_id` nên `revoke_family` xóa được cả nó.
  - Thứ tự kiểm: token tồn tại → user còn, không bị khóa/thu hồi → mới tới rotation. Token của family đã khai tử thì
    không còn trong Redis → 401 thường, **không** sinh thêm `refresh_reuse` (mỗi vụ chỉ một sự kiện).
  - Không có "grace period" (§9).
  - Kiểm: `tests/test_rotation.py` (7 test, đã kiểm ngược: tắt phát hiện thì 3 test reuse hỏng) và chạy KB3b qua
    Nginx thật trên Docker, cả hai thứ tự tấn công.

## 4. DPoP (RFC 9449 §4.3)

- Kiểm đủ các bước: `typ` phải là `dpop+jwt`, `alg` bất đối xứng (ES256), chữ ký khớp `jwk`, `jwk` không chứa khóa riêng, `htm`/`htu` khớp request, `iat` trong cửa sổ 60 giây, `ath` khớp hash access token, khóa khớp `cnf.jkt`.
- Lưu `jti` của proof trong Redis trong thời gian cửa sổ để chặn dùng lại proof. Refresh token cũng gắn với khóa DPoP.
- Phía trình duyệt: khóa DPoP tạo bằng WebCrypto **không xuất được**, lưu trong IndexedDB.
- `htu` dựng từ `PUBLIC_BASE_URL` trong `.env` (ví dụ `https://minishop.lab`), vì sau reverse proxy host/scheme mà uvicorn thấy không tin cậy được (§15.1).
- **Cài đặt** (`backend/app/dpop.py`, `auth.py`, `frontend/src/api/dpop.ts`):
  - Kiểm theo thứ tự: `typ`/`alg` → `jwk` (EC P-256, không có `d`) → chữ ký → `htm`/`htu` → `|now − iat| ≤ DPOP_IAT_WINDOW_S`
    → `ath` (khi có access token) → `jti` chưa dùng. Mọi lỗi trả cùng một 401, header `WWW-Authenticate: DPoP algs="ES256"`.
  - `jti` giữ trong Redis `dpop_jti:{jkt}:{jti}` gấp đôi cửa sổ (proof cũ nhất còn hợp lệ có `iat = now − window`); key theo
    từng khóa nên client này không chiếm trước được `jti` của client khác.
  - Đăng nhập: proof kiểm trước mật khẩu; refresh token lưu `jkt`, access token mang `cnf.jkt`, `token_type: "DPoP"`.
  - Refresh: proof phải ký bằng đúng khóa của refresh token, kiểm **trước** rotation, nên cookie bị lộ mà không có khóa
    riêng thì không đốt được token, không kích được khai tử family.
  - API: chỉ nhận scheme `DPoP`; token không có `cnf` (cấp lúc DPOP=off) bị từ chối; không đọc `?access_token=`.
    Token hợp lệ dùng với khóa khác → 401 nhưng log request vẫn có `user_id`/`token_id` → Wazuh thấy token bị dùng trộm.
  - `/auth/logout` không đòi proof (chỉ thu hồi, không cấp gì).
  - DPOP=off: server bỏ qua header `DPoP`, cấp token Bearer như cũ.
  - Frontend: login/refresh **luôn** gửi proof; dùng scheme theo `token_type` server trả về, nên không cần biết cờ của
    server. Khóa `extractable: false`, lưu IndexedDB `minishop` (không có IndexedDB thì giữ trong bộ nhớ, F5 phải đăng nhập lại).
  - Kiểm: `tests/test_dpop_server.py` (26 test, đã kiểm ngược từng bước: gỡ bước nào thì test hỏng, trừ kiểm `alg`
    sớm vì `jwt.decode(algorithms=[ES256])` cũng chặn); chạy qua Nginx thật với `common/dpop.py` và với chính
    `dpop.ts`; điều khiển Chrome headless đăng nhập, F5, đặt đơn ở cả DPOP on/off.
  - Locust và script tấn công dùng `common/dpop.py` khi chạy After (việc của Thiện).

## 5. Hàm dùng chung `make_dpop_proof` (§7, §15.11)

- Đặt ở module dùng chung `common/dpop.py` để Locust và script tấn công cùng import.
- PyJWT mặc định đặt `typ`, phải ghi đè thành `dpop+jwt`.
- Proof phải gắn với một khóa, nên khóa do `DPoPKey` giữ và signature là
  `make_dpop_proof(key, method, url, access_token=None, nonce=None)`.

## 6. Thu hồi & khóa — stateless JWT (§15.4)

Access token là JWT stateless nên để thu hồi giữa chừng, mỗi request kiểm tra Redis:

- **jti denylist**: `jti` nằm trong denylist → từ chối.
- **`revoke_after` theo user**: `iat ≤ revoke_after` → từ chối (so sánh theo giây; token cấp trong cùng giây với lệnh thu hồi cũng bị chặn).
- **user bị khóa**: nếu user đang `locked` → từ chối.
- Lưu `jti → family_id` trong Redis để từ một access token lần ngược ra family khi cần thu hồi.

## 7. Endpoint internal (§6, §15.5)

- API chạy **2 server uvicorn trong cùng một container** (một process): server chính ở `8000` (có `--proxy-headers`), server internal ở `8081`.
- Server internal 8081 publish **chỉ trên `127.0.0.1` của Web Server** (`127.0.0.1:8081:8081`). Cổng `8000` không publish ra host.
- Bắt buộc header `X-Internal-Key` (lấy từ `.env`).
- `POST /internal/revoke` theo `token_id`: thu hồi token đó **và cả family** của nó.
- `POST /internal/revoke` theo `user_id`: đặt `user:revoke_after` = hiện tại (chặn cả access lẫn refresh cấp trước mốc). Active response **ưu tiên cách này** cho thu hồi bền vững (xem `docs/report-week1.md`).
- `POST /internal/lock`: đặt `user:locked` với TTL = thời gian khóa (mặc định `LOCK_DEFAULT_S=900s`, tự mở khi hết hạn), **và** nâng `revoke_after` lên hiện tại (watermark **vĩnh viễn, không TTL** — token cấp trước mốc chết luôn, kể cả sau khi hết khóa).
  - Tuần 9: body thêm `permanent` (khóa **không TTL**, chỉ admin mở; loại trừ với `seconds` → 400), `reason`
    (`account_compromise` | `bola` | `privilege_escalation` | `unspecified`) và `rule_id` (chữ số). Giá trị `user:locked`
    là JSON `{reason, rule_id, since}`; giá trị cũ `"1"` vẫn tính là đang khóa. Trang admin hiện lý do, luật, lúc khóa,
    và "tự mở sau N phút" hoặc "đến khi admin mở khóa". Active response: 100212, 100261 khóa `permanent`; 100220 khóa tạm.
- Server internal 8081 **không** phát `log_type:request` (tránh lẫn với traffic người dùng).

## 8. KB3a — Trộm & phát lại access token qua script quảng cáo độc hại (control: DPoP)

- **Kịch bản (bản tuần 9):** SPA bị nhúng một "SDK quảng cáo" độc hại (`frontend/src/kb3a/malicious-ad.tsx`, mô phỏng
  dependency bị cài cắm / malvertising) chạy TRONG origin. Nó hook `window.fetch` để trộm access token trong bộ nhớ
  (header `Authorization`), hiện pop-up quảng cáo, và khi nạn nhân bấm "×" thì mở TAB MỚI sang máy kẻ tấn công kèm
  token trên query (`?t=`). Thu thập: `attacks/kb3a_collector.py` (đọc `?t=`, phát lại `GET /api/me`). Bật demo bằng
  link `?kb3a` trên trang sản phẩm. (Bản cũ — token-in-URL rò qua `Referer` + trang tĩnh `/kb3a/`, cờ `TOKEN_IN_URL`,
  `ReferrerPolicyMiddleware`, snippet `referrer_*.conf` — đã bỏ hẳn tuần 9 vì bị đánh giá là kịch bản không thực tế.)
- **Vì sao in-memory không đủ:** access token cố ý chỉ nằm trong bộ nhớ (không localStorage, không URL) — chống được
  đọc lại sau F5 và XSS-để-dành, nhưng KHÔNG chống mã đang chạy cùng origin: hook `fetch` vẫn lấy được token lúc app
  gọi API. Cần nói rõ trong báo cáo: lưu token ở đâu KHÔNG phải lớp phòng thủ chống mã trong origin.
- **Control quyết định = DPoP (RFC 9449).** Before (`DPOP=off`): token là Bearer, kẻ tấn công phát lại từ máy mình →
  200. After (`DPOP=on`): token gắn `cnf.jkt` (vân tay khóa công khai của trình duyệt nạn nhân, khóa
  `extractable=false` ở `src/api/dpop.ts`); kẻ tấn công có chuỗi token nhưng không có khóa riêng để ký proof → server
  trả 401 (`app/auth.py` `get_current_user`, nhánh `claims.jkt`/`_proof_jkt`). KB3a không còn cờ/hạ tầng riêng.
- **CSP là defense-in-depth, không phải lớp chặn chính:** CSP của SPA (`default-src 'self'`, trong
  `deploy/nginx/templates/default.conf.template`) chặn nạp script bên thứ ba và mọi kênh exfil `fetch/img/form` sang
  origin khác, nhưng KHÔNG chặn mã trong bundle `'self'` (dependency bị cài cắm) và KHÔNG chặn điều hướng top-level
  (baseline không có `navigate-to`) — nên cú bấm × vẫn mang token sang Kali. DPoP mới làm token bị trộm thành vô dụng.

## 9. Luồng refresh phía frontend

Cài đặt: `frontend/src/api/client.ts`, `frontend/src/auth/AuthContext.tsx`. Test KB3b: `backend/tests/test_rotation.py`.

**Hiện tại (Before, đã chạy trên Web Server):**

```text
Mở/F5 trang ──► POST /auth/refresh (cookie tự gửi) ──200──► access token (bộ nhớ) ──► GET /api/me ──► đã đăng nhập
                                                   └─401──► ẩn danh (trang cần đăng nhập → /login)
Gọi API ──401──► refresh 1 lần (single-flight) ──200──► gửi lại request
                                               └─401──► ẩn danh → /login
Đăng xuất ──► POST /auth/logout (thu hồi cả family, xóa cookie) ──► ẩn danh
```

- Access token chỉ ở bộ nhớ JS; refresh token chỉ ở cookie HttpOnly — JS không đọc/ghi được nên **rotation không
  đòi sửa frontend**: response `/auth/refresh` có `Set-Cookie` mới thì trình duyệt tự thay.
- Single-flight: mọi request cùng gặp 401 chờ chung một promise refresh (kể cả React StrictMode gọi effect 2 lần ở dev).
- Làm mới kiểu phản ứng (khi 401), không hẹn giờ trước `exp`: access sống 5 phút, refresh thừa chỉ tạo log nhiễu.

**Khi bật `TOKEN_ROTATION=on`:**

- **Nhiều tab = tự gây reuse.** Single-flight chỉ trong một tab. Hai tab cùng refresh gần như đồng thời gửi CÙNG cookie
  → request sau bị coi là tái sử dụng → thu hồi cả family → người dùng thật bị đăng xuất (và sinh `refresh_reuse` giả).
  **Đã xử lý** bằng khóa liên tab Web Locks API (`navigator.locks.request("minishop-refresh", ...)` trong
  `refreshAccess`); vì cookie dùng chung giữa các tab, tab chờ khóa sẽ gửi cookie MỚI nên không thành reuse.
  `navigator.locks` chỉ có trên HTTPS; thiếu thì vẫn refresh, chỉ mất bảo vệ liên tab. **Không** thêm "grace period" ở
  backend (cho dùng lại token cũ vài giây) vì làm yếu đúng cơ chế KB3b cần chứng minh.
- Bị phát hiện reuse → backend trả 401 như mọi lỗi khác → frontend về `/login`. Không phân biệt lý do trên UI (giữ
  nguyên tắc 401 chung chung, §15.2).
- Test KB3b chạy thêm thứ tự "kẻ tấn công xoay trước": nạn nhân refresh bằng token cũ → reuse → token kẻ tấn công
  vừa nhận cũng chết theo family. Đây là điểm mấu chốt để báo cáo Before/After.
- Sự kiện `refresh_reuse` ghi `count=1, window_s=0, threshold=1` (một lần dùng lại là bằng chứng chắc chắn, không cần
  ngưỡng), `token_id=null` (request refresh không có access token), kèm `family_id`. Rule Wazuh chỉ dựa vào `event_type`.
- Sự kiện này **luôn được ghi** khi rotation bật, **không** phụ thuộc `BEHAVIOR_MODULE`: phát hiện tái sử dụng là một
  phần của rotation (lớp chặn deterministic, §3), không phải của module đếm theo ngưỡng. Nếu phụ thuộc cờ hành vi thì
  API vẫn khai tử family nhưng không để lại dấu vết cho Wazuh. Ở Before rotation tắt nên sự kiện không xuất hiện.
- DPoP: `/auth/login` và `/auth/refresh` kèm proof; khóa WebCrypto non-extractable lưu IndexedDB (§4).
