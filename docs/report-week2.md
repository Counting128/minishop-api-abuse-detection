# Báo cáo tuần 2

> **Đây là báo cáo sống của tuần 2.** Ghi lại những gì đã làm được và chưa làm được trong tuần.
> Mọi plan hoặc việc đang làm dở ngưng giữa chừng đều viết vào đây, rồi tiếp tục cập nhật cho đến khi
> xong thì thôi. Việc đã xong giữ lại để tổng kết (đánh dấu `[x]`), không xóa.
>
> Đầu tuần file này là **kế hoạch**; cập nhật dần trạng thái từng mục trong tuần.

## 1. Mục tiêu tuần

Hoàn thiện giai đoạn dựng lab + Wazuh + khung mini shop theo đề cương, đồng thời dứt điểm hai vấn đề
tồn của tuần 1 (Wazuh chưa tách trường JSON; seed.py ghi file lỗi quyền). Đây là nền để tuần 3 viết luật
tương quan KB1–KB3 và bắt đầu xoay vòng refresh token.

**Trạng thái xuất phát (đã xong ở tuần 1 — xem `report-week1.md` §1):** lab 4 máy (Kali, Client, Web Server, Wazuh Server) đã dựng xong,
stack Docker chạy end-to-end OK, log JSON đã tới Wazuh (index `wazuh-archives-*`, có `data.srcip`).
→ **Không cần smoke test lại từ đầu**; tuần 2 đi thẳng vào xử lý 2 vấn đề tồn + phần phân tích.

## 2. Tổng kết nhanh

**Đã làm được:**

- [x] **Sửa seed.py ghi file ra host** (Bảo): `SEED_OUT_DIR` + bind mount `../attacks`,`../locust` vào
  `/srv`; test_seed 12/12 xanh. **Đã xác minh trên Web Server:** một lệnh seed ra `attacks/kb1_combos.txt`
  (500 dòng) + `locust/users.csv` (22 dòng) trên host (cần `chmod 777 attacks locust` cho UID 10001 ghi).
- [x] **Khung frontend React** (Bảo): Vite + React SPA trong `frontend/` — đăng nhập, sản phẩm, đơn của tôi;
  Nginx serve bản build cùng origin với API. Thêm `GET /api/me/orders` (pytest 117/117 xanh). Đã kiểm
  build image + định tuyến Nginx bằng API giả trên máy dev. **Đã xác minh trên Web Server** (2026-10-21): login,
  xem đơn + chi tiết, F5 giữ phiên, đăng xuất; log đúng (xem §8).
- [x] **Sửa decoder Wazuh** (Thiện): sibling decoder `minishop` (JSON_Decoder + map `srcip`),
  lưu ở `deploy/wazuh/minishop_decoder.xml`. `wazuh-logtest` OK cả `app.json` + `nginx.json`; Discover lọc
  được `data.log_type`, `data.user_id`, `data.status`... (xem §4).
- [x] **Rule nền 4 loại log** (Thiện): `deploy/wazuh/minishop_rules.xml`, ID 100100 (cha, level 0) +
  100110 request / 100120 auth / 100130 behavior / 100140 nginx (level 3). `wazuh-logtest` đúng cả 4 (xem §5.1).
- [x] **Locust traffic sạch + chốt ngưỡng rate limit** (Thiện): `locust/locustfile.py`, đo 3 mức
  20/50/100 user trên Client → **0 lỗi, không 429, không 5xx**; giữ nguyên `rate=50r/s burst=100` (xem §8).
  `locust/constraints.txt` sinh từ venv Locust (locust 2.46.7, PyJWT 2.15.1, cryptography 50.0.2, httpx 0.28.1).
- [x] **Chuẩn bị rotation cho tuần 3** (Bảo): (a) `backend/tests/test_rotation.py` — 7 test KB3b
  `xfail(strict=True, raises=NotImplementedError)`; (b) ghi chú luồng refresh ở `token-design.md` §9.
  pytest: 117 passed, 7 xfailed.

**Đang làm / chưa xong:**


---

## 3. Thứ tự & phụ thuộc

Smoke test đã xong ở tuần 1 nên **không còn là việc chặn**. Việc chặn mới của tuần 2 là **sửa decoder
cho tách đủ field JSON** — vì mọi luật nền và luật tương quan KB1–KB3 (tuần 3) đều lọc theo
`data.log_type`, `data.user_id`... mà hiện chỉ `data.srcip` tách được.

```text
Tuần 1: lab + stack + e2e + log tới Wazuh (data.srcip)  ──► ĐÃ XONG
                         │
                         ▼
Thiện: sửa decoder tách đủ field ──► rule nền ──► (tuần 3) rule tương quan KB
                         │
                         ▼
          Locust ──► hiệu chỉnh rate limit

Bảo (song song): sửa seed ghi file ─┐
                 frontend React  ───┴─► không phụ thuộc Wazuh
```

---

## 4. Việc chặn đầu tuần — sửa decoder Wazuh (Thiện)

Vấn đề tồn từ tuần 1 (xem [report-week1.md §3.1a](report-week1.md)): trên Discover **chỉ `data.srcip`**
được tách; các trường khác (`log_type, path, status, user_id, token_id, object_id, route`) không thành
field, phải tìm trong `full_log`. Nghi do decoder tùy biến `minishop-srcip` làm Wazuh không parse JSON
như bình thường.

- Cho Wazuh parse JSON gốc đầy đủ **và** vẫn có `srcip` (map từ `src_ip`); đọc cả `app.json` + `nginx.json`.
- Kiểm bằng `wazuh-logtest` trên mẫu của cả 2 file.
- **Done:** trên Discover lọc được `data.log_type`, `data.user_id`, `data.status`... như field riêng (không
  phải tìm trong `full_log`).
- **Trạng thái:** ✓ xong 2026-10-21. Nguyên nhân: `minishop-srcip` là decoder con của `json` chỉ có regex →
  JSON_Decoder của cha không chạy. Sửa: 2 decoder trùng tên `minishop` (sibling) — một chạy JSON_Decoder, một
  map `src_ip`→`srcip`. Cài đặt + cách kiểm: `docs/lab-setup.md` §9.

---

## 5. Thiện

### 5.1. Rule nền theo loại log (sau khi decoder tách được field)

- 4 nhóm sibling rule nhận diện: `request` / `auth` / `behavior` / `nginx`, mỗi nhóm có rule cha theo
  `log_type`.
- **Done:** mỗi loại log sinh alert đúng nhóm rule, level thấp (nền), có comment "tuần 3 bổ sung tương
  quan KB1–KB3".
- **Trạng thái:** ✓ xong 2026-10-21. **Bẫy đã gặp:** log `behavior` có cả `timestamp` + `event_type` nên rule
  Suricata gốc `86600` (level 0) bắt trước → không ra alert. Sửa: `100130` nhận 2 cha `<if_sid>100100, 86600</if_sid>`
  (không sửa rule gốc). Tuần 3 viết rule con cho behavior thì bám vào `100130`, đừng bám `100100`.

### 5.2. Locust traffic sạch + ngưỡng rate limit (stack đã chạy sẵn)

- Dựng Locust trên Client, dùng `locust/users.csv`.
- **Ràng buộc kép** khi chỉnh `rate=50r/s burst=100`: (a) traffic sạch không 429 **và** (b) mỗi IP KB1
  ~25 req không bị baseline chặn — đừng chỉ chỉnh theo (a).
- Sinh `locust/constraints.txt` (`pip freeze` trong venv Locust — việc treo từ tuần 1).
- **Done:** chạy Locust tải thường không thấy `429` / `limit_req` trong `nginx.json`; ghi lại con số
  ngưỡng đã chốt vào §8 bên dưới.
- **Trạng thái:** ✓ đo xong 2026-10-21 (số liệu §8), ngưỡng giữ nguyên. Quy trình: `docs/lab-setup.md` §10.

---

## 6. Bảo

### 6.1. Sửa seed.py để ghi file ra ngoài container

Vấn đề tồn từ tuần 1 (xem [report-week1.md §3.1b](report-week1.md)): seed ghi DB OK nhưng tính sai đường
dẫn `kb1_combos.txt` + `users.csv` trong container (cố tạo `/attacks`) → lỗi quyền, phải workaround thủ công.

- Sửa đường dẫn để ghi `attacks/kb1_combos.txt` + `locust/users.csv` ra host (bind mount), không chép tay.
- **Done:** một lệnh `seed` → dữ liệu DB + 2 file xuất hiện trên host; `pytest` vẫn xanh.

### 6.2. Khung frontend React (chạy ở Before, `DPOP=off`)

- Trang: đăng nhập, danh sách sản phẩm, "đơn hàng của tôi" — gọi API **qua Nginx** (HTTPS).
- Ghi chú trước (không làm tuần này): khi After bật DPoP, frontend phải ký proof — đánh dấu là việc
  tuần 3+ để không bất ngờ.
- **Done:** login được, xem sản phẩm + đơn của mình trên web.
- **Trạng thái:** ✓ xong, đã xác minh trên Web Server (xem §8).

### 6.3. Chuẩn bị rotation cho tuần 3

Cơ chế `security.py` đã có; tuần 2 chỉ cần chuẩn bị, **không** code rotation flow mới:

- (a) Viết/soát test KB3b (refresh reuse → thu hồi family), có thể để `xfail`.
- (b) Phác luồng UI gọi `/auth/refresh`.
- **Done:** có test KB3b khung + 1 ghi chú ngắn luồng refresh cho tuần 3.
- **Trạng thái:** ✓ xong. Test bao: xoay cookie giữ thuộc tính, cùng family, chuỗi refresh hợp lệ không bị coi
  là reuse, KB3b cả hai thứ tự (kẻ tấn công dùng sau / dùng trước), không ảnh hưởng family khác, log không lộ
  token/hash. Tuần 3 cài xong → test XPASS báo đỏ → bỏ marker + xóa
  `test_refresh_with_rotation_on_is_not_implemented_yet`.

---

## 7. Tiêu chí hoàn thành tuần 2

- [x] `wazuh-logtest` decode **cả** `app.json` + `nginx.json`; Discover lọc được `data.log_type`,
  `data.user_id`, `data.status`... như field riêng (không phải `full_log`). ✓
- [x] Rule nền cho 4 loại log chạy đúng. ✓ (wazuh-logtest: 100110/100120/100130/100140)
- [x] Một lệnh `seed` ra đủ dữ liệu + 2 file mẫu trên host. ✓ (Web Server: 500 + 22 dòng)
- [x] Locust tải thường **không** 429; ngưỡng rate limit đã chốt (thỏa cả KB1). ✓ (giữ `50r/s burst=100`)
- [x] `locust/constraints.txt` đã sinh. ✓ (`pip freeze` venv Locust trên Client)
- [x] Đăng nhập + xem sản phẩm/đơn trên web. ✓ (Web Server, Firefox trên Client)

---

## 8. Số liệu & ghi chú chốt trong tuần

> Ghi lại con số/kết quả thực tế khi làm (ngưỡng rate limit sau hiệu chỉnh, lỗi gặp phải & cách xử lý,
> thay đổi so với kế hoạch...).

- **Frontend = Vite + React SPA**, không Next.js: build tĩnh do Nginx serve, không thêm container Node; token
  chỉ ở bộ nhớ trình duyệt (không `localStorage`), refresh cookie `Path=/auth`; DPoP sau này ký bằng WebCrypto.
- **Endpoint mới `GET /api/me/orders`** (đã ghi CLAUDE.md §5): luôn lọc theo user ở cả Before/After, không
  thuộc kịch bản. Lý do: không có nó frontend phải dò `/api/orders/{id}` — giống hệt KB2, làm nhiễu module hành vi.
- **Nginx tách location** (báo Thiện): `/api/`, `/auth/`, `/health`, `/docs`... → API **có** `limit_req`
  (`snippets/proxy_api.conf`); còn lại → SPA **không** rate limit. Hệ quả:
  - Hiệu chỉnh ngưỡng: lọc `nginx.json` theo `limit_req != ""` để chỉ đếm request API.
  - Đường dẫn lạ ngoài các prefix API giờ trả `index.html` (200) thay vì tới API (404 trong `app.json`).
- Trang SPA có CSP `default-src 'self'` nhưng **không** đặt `Referrer-Policy`: trang nạn nhân KB3a (tuần sau)
  cần đặt policy theo cờ `TOKEN_IN_URL`, xem `report-week1.md` [KB3a].
- **Xác minh frontend trên Web Server (2026-10-21)**, client `192.168.50.20`:
  - F5 ở `/orders` → `POST /auth/refresh` 200 → `/api/me` → `/api/me/orders`: phiên khôi phục, `token_id` mới.
  - Mở chi tiết đơn → `/api/orders/178` 200, `route:"/api/orders/{id}"`, `object_id:178`.
  - Đăng xuất → dòng `auth` `action:logout, user_id:2`; request `/auth/logout` 204 (dòng `request` có
    `user_id:null` — đúng thiết kế, ai đăng xuất đọc ở dòng `auth`).
  - `nginx.json`: request API `limit_req:"PASSED"`, `/assets/*` `limit_req:""`. Không có token/cookie/mật khẩu trong log.
- **Lỗi API tắc dưới tải đồng thời (đã sửa, ✓ xác minh trên Web Server)**: bắn 400 request / 100 luồng vào
  `/api/products` từ Client → 124×200, 34×429, **125×500, 117×504**. `docker logs api`: `QueuePool limit of size
  5 overflow 10 reached, timeout 30.00`. Nguyên nhân: pool mặc định của SQLAlchemy (15) < 40 thread FastAPI; thread
  chờ kết nối, kết nối chờ thread rảnh để trả về pool (`get_db` kiểu `yield`) → tắc. Sửa: `DB_POOL_SIZE=20`,
  `DB_MAX_OVERFLOW=30` trong `.env` (bắt buộc), app **từ chối khởi động** nếu tổng < 40. Rate limit (429) vẫn
  đúng sau khi tách location. **Sau sửa**, cùng lệnh bắn: **183×200, 217×429, không còn 500/504**, chạy xong
  ngay (≈ burst 100 + 50r/s trong thời gian bắn). **Báo Thiện**: Locust trước bản sửa sẽ thấy 500/504 giả, không phải do ngưỡng.
- **Rule nền đã vào indexer**: `wazuh-alerts-*` có alert `rule.id:100110` (groups `minishop, minishop_request`) từ đợt
  Locust; `firedtimes` = 17.104 = đúng tổng request API trong `nginx.json` → Wazuh không sót dòng nào.
  **Lưu ý tuần 3:** 15 phút Locust ≈ 17k alert request → hạ `100110`/`100140` xuống level 2 trước khi chạy tấn công
  song song Locust, để alert KB1–KB3 không bị chìm (rule vẫn giữ để rule con bám).
- **Ngưỡng rate limit đã chốt: giữ `rate=50r/s burst=100 nodelay`** (key `$binary_remote_addr` sau realip).
  Locust trên Client (1 IP), `wait_time` 1–5 s, mỗi mức 5 phút, `-u 20 / 50 / 100`:
  - Mức 100 user: 9.956 request, **0 lỗi**, **33,2 req/s** trung bình.
  - `nginx.json` (chỉ request API, cộng dồn cả 3 mức): 16.934×200, 170×204 (= 20+50+100 logout khi dừng),
    **0×429, 0×5xx**.
  - Dư địa: mức nặng nhất ≈ 2/3 `rate`. KB1: ~25 request/IP ≪ `burst=100` → baseline không chặn KB1, đúng thiết kế
    (module hành vi mới bắt).
  - Đo sau bản sửa pool DB; trước bản sửa API tự sinh 500/504 dưới tải đồng thời.
- **Rotation (tuần 3) — điểm cần chốt**, chi tiết `token-design.md` §9: (1) nhiều tab refresh đồng thời sẽ
  tự gây reuse → đề xuất Web Locks phía frontend, **không** grace period ở backend; (2) giá trị
  `count/window_s/threshold` của `refresh_reuse` (đề xuất 1/0/1); (3) `refresh_reuse` có phụ thuộc
  `BEHAVIOR_MODULE` không (test khung giả định không).
- Việc tuần 3+ của frontend: ký DPoP proof khi `DPOP=on` (TODO trong `frontend/src/api/client.ts`); refresh
  đã single-flight để không tự gây "reuse" khi bật rotation.

---

## 9. Bằng chứng (ảnh chụp)

Ảnh ở `reports/screenshots/Tuan2/` (thư mục `reports/` gitignore → gửi Thiện qua Drive/Zalo, không có trên GitHub).
Kết quả pytest cuối tuần: **126 collected, 119 passed, 7 xfailed** (gồm 2 test pool DB thêm sau sự cố §8).

| Tiêu chí / nội dung | Ảnh | Phần |
|---|---|---|
| Seed ghi file ra host (500 + 22 dòng) | `00_seed-500-22-dong.png` | Bảo |
| Web: đăng nhập + đơn của tôi | `01_web-don-hang-cua-toi.png` | Bảo |
| Log JSON không lộ token; `object_id`; file tĩnh `limit_req:""` | `02a_…`, `02b_…` | Bảo |
| **Sự cố** API tắc dưới tải → nguyên nhân → sau sửa | `03a_…500-504` → `03b_…queuepool` → `03c_…chi-200-429` | Bảo |
| Decoder: bản cũ chỉ `srcip` → agent đọc JSON → logtest đủ field → Discover | `04a` → `04b` → `04c` → `04d` | Thiện |
| **Bẫy** rule Suricata 86600 → sau sửa ra 100130 | `05a_…86600` → `05c_…100130` | Thiện |
| Rule nền request/auth (+ nginx trong `05a`); alert vào indexer | `05b_…`, `05d_…100110` | Thiện |
| Locust 100 user 0 lỗi; nginx không 429 → chốt `50r/s burst=100` | `06a_…`, `06b_…` | Thiện |
| `locust/constraints.txt` | `07_locust-constraints.png` | Thiện |
| pytest (gồm 7 test KB3b xfail) | `08_pytest-119-passed-7-xfailed.png` | Bảo |
