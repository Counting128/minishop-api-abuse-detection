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

## 4. DPoP (RFC 9449 §4.3)

- Kiểm đủ các bước: `typ` phải là `dpop+jwt`, `alg` bất đối xứng (ES256), chữ ký khớp `jwk`, `jwk` không chứa khóa riêng, `htm`/`htu` khớp request, `iat` trong cửa sổ 60 giây, `ath` khớp hash access token, khóa khớp `cnf.jkt`.
- Lưu `jti` của proof trong Redis trong thời gian cửa sổ để chặn dùng lại proof. Refresh token cũng gắn với khóa DPoP.
- Phía trình duyệt: khóa DPoP tạo bằng WebCrypto **không xuất được**, lưu trong IndexedDB.
- `htu` dựng từ `PUBLIC_BASE_URL` trong `.env` (ví dụ `https://minishop.lab`), vì sau reverse proxy host/scheme mà uvicorn thấy không tin cậy được (§15.1).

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
- Server internal 8081 publish **chỉ trên `127.0.0.1` của App VM** (`127.0.0.1:8081:8081`). Cổng `8000` không publish ra host.
- Bắt buộc header `X-Internal-Key` (lấy từ `.env`).
- `POST /internal/revoke` theo `token_id`: thu hồi token đó **và cả family** của nó.
- `POST /internal/revoke` theo `user_id`: đặt `user:revoke_after` = hiện tại (chặn cả access lẫn refresh cấp trước mốc). Active response **ưu tiên cách này** cho thu hồi bền vững (xem `docs/report-week1.md`).
- `POST /internal/lock`: đặt `user:locked` với TTL = thời gian khóa (mặc định `LOCK_DEFAULT_S=900s`, tự mở khi hết hạn), **và** nâng `revoke_after` lên hiện tại (watermark **vĩnh viễn, không TTL** — token cấp trước mốc chết luôn, kể cả sau khi hết khóa).
- Server internal 8081 **không** phát `log_type:request` (tránh lẫn với traffic người dùng).

## 8. KB3a — Referrer-Policy (§15.7)

- Khi `TOKEN_IN_URL=on` (Before), đặt header `Referrer-Policy: unsafe-url` để token rò qua `Referer` — đánh dấu `# INTENTIONAL-VULN (Before)`. After tắt cờ, không đặt header này.
- Trang tấn công (trang tải ảnh từ Kali): xem `docs/scenarios.md`. Lưu ý trình duyệt áp policy theo trang HTML đang mở, không theo response JSON của API — chi tiết follow-up ở `docs/report-week1.md`.

## 9. Luồng refresh phía frontend (chuẩn bị rotation tuần 3)

Cài đặt: `frontend/src/api/client.ts`, `frontend/src/auth/AuthContext.tsx`. Test khung KB3b: `backend/tests/test_rotation.py`
(`xfail(strict=True)` — cài xong rotation thì bỏ marker).

**Hiện tại (Before, đã chạy trên App VM):**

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

**Cần lưu ý khi bật `TOKEN_ROTATION=on` (tuần 3):**

- **Nhiều tab = tự gây reuse.** Single-flight chỉ trong một tab. Hai tab cùng refresh gần như đồng thời gửi CÙNG cookie
  → request sau bị coi là tái sử dụng → thu hồi cả family → người dùng thật bị đăng xuất (và sinh `refresh_reuse` giả).
  Hướng xử lý đề xuất: khóa liên tab bằng Web Locks API (`navigator.locks.request("minishop-refresh", ...)`); vì cookie
  dùng chung giữa các tab, tab chờ khóa sẽ gửi cookie MỚI nên không thành reuse. **Không** thêm "grace period" ở
  backend (cho dùng lại token cũ vài giây) vì làm yếu đúng cơ chế KB3b cần chứng minh.
- Bị phát hiện reuse → backend trả 401 như mọi lỗi khác → frontend về `/login`. Không phân biệt lý do trên UI (giữ
  nguyên tắc 401 chung chung, §15.2).
- Test KB3b chạy thêm thứ tự "kẻ tấn công xoay trước": nạn nhân refresh bằng token cũ → reuse → token kẻ tấn công
  vừa nhận cũng chết theo family. Đây là điểm mấu chốt để báo cáo Before/After.
- **Chưa chốt**, quyết định khi cài tuần 3: `count/window_s/threshold` của sự kiện `refresh_reuse` (đề xuất 1/0/1 vì
  reuse là bằng chứng chắc chắn); sự kiện này có phụ thuộc `BEHAVIOR_MODULE` không (test khung giả định **không** —
  phát hiện là một phần của rotation, §3).
- DPoP (sau rotation): `/auth/login` và `/auth/refresh` cũng phải kèm proof; khóa WebCrypto non-extractable lưu IndexedDB (§4).
