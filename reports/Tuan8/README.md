# reports/Tuan8: minh chứng tuần 8 (đánh giá Before/After)

| Thư mục / file | Nội dung |
| --- | --- |
| `KetQua_BeforeAfter.md` | **Bản gửi cô** (không ngày): bảng Before/After, diễn biến lượt tiêu biểu, báo nhầm, bỏ sót, p95, giới hạn |
| `1_do_tan_cong/` | File `attacks/measure.py` ghi trên Kali: `measure_before.json`, `measure_after.json`, `measure_after_h6.json` (đo lại KB3b, KB4 sau H6), `measure_after_kb2_lock.json` (đo lại KB2 After sau khi đổi sang khóa tài khoản) và log màn hình `*_log.txt` |
| `2_log_lab/` | Log lấy từ lab: `nginx.json.gz` (mini-shop-vm), `alerts_minishop.json` (Wazuh, luật 1002xx, gộp các ngày đo), `ar_log.txt` (active-responses.log) |
| `3_locust/` | CSV của Locust trên client-vm: `before_{1,2,3}`, `after_{1,2,3}` (p95), `fp_after` (false positive) |
| `4_ket_qua/` | Kết quả tính từ các file trên: `timing.json` (phát hiện + thời gian), `fp_after.json`, `p95.json`, `incident_timeline.{md,json}` |
| `screenshots/` | Ảnh minh chứng, mô tả từng ảnh ở `docs/report-week8.md` §5.6 |

Tính lại kết quả (chạy ở thư mục gốc repo):

```bash
T=reports/Tuan8
M="$T/1_do_tan_cong/measure_before.json $T/1_do_tan_cong/measure_after.json $T/1_do_tan_cong/measure_after_h6.json:after_h6 $T/1_do_tan_cong/measure_after_kb2_lock.json:after_lock"
L="--nginx $T/2_log_lab/nginx.json.gz --alerts $T/2_log_lab/alerts_minishop.json --ar $T/2_log_lab/ar_log.txt"
python3 attacks/eval_wazuh.py timing --measure $M $L --out $T/4_ket_qua/timing.json
python3 attacks/incident_timeline.py --measure $M $L --out $T/4_ket_qua/incident_timeline.json --md $T/4_ket_qua/incident_timeline.md
python3 attacks/eval_wazuh.py fp --since 2026-11-28T14:47:06Z --until 2026-11-28T14:59:36Z $L --out $T/4_ket_qua/fp_after.json
python3 locust/compare_p95.py --before $T/3_locust/before_*_stats.csv --after $T/3_locust/after_*_stats.csv --out $T/4_ket_qua/p95.json
