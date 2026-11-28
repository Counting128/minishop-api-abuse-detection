"""Test hai script đánh giá tuần 8: attacks/eval_wazuh.py (phát hiện, thời gian, false positive) và
locust/compare_p95.py (p95 Before/After). Dữ liệu giả lập theo đúng định dạng log thật: nginx.json
(deploy/nginx/templates/default.conf.template), alerts.json của Wazuh (timestamp dạng +0700) và
active-responses.log (block_ip.sh / revoke_session.sh).
"""

import gzip
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = _load("attacks/eval_wazuh.py", "eval_wazuh")
cp = _load("locust/compare_p95.py", "compare_p95")


def _write_lines(path, recs):
    path.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return str(path)


def _nginx(ts, ip="192.168.50.10", status=401, path="/api/auth/login"):
    return {"timestamp": ts, "log_type": "nginx", "src_ip": ip, "method": "POST", "path": path,
            "status": status, "bytes": 10, "request_time": 0.01, "user_agent": "x", "limit_req": "-"}


def _alert(ts, rule_id, level):
    return {"timestamp": ts, "rule": {"level": level, "id": rule_id, "description": "d"},
            "data": {"srcip": "192.168.50.10"}}


def test_parse_ts_formats():
    a = ev.parse_ts("2026-11-27T12:57:46Z")
    assert ev.parse_ts("2026-11-27T19:57:46.000+0700") == a
    assert ev.parse_ts("2026-11-27T19:57:46+07:00") == a
    assert ev.parse_ts("2026-11-27T12:57:46") == a  # không ghi múi giờ = UTC


def test_timing_detected_and_not(tmp_path):
    measure = {"data": {"kb1": {"after": {"runs": [
        {"run": 1, "started_utc": "2026-11-27T12:57:40+00:00", "duration_s": 29.0},
        {"run": 2, "started_utc": "2026-11-27T13:20:00+00:00", "duration_s": 29.0},
    ]}}}}
    nginx = ev.load_nginx([_write_lines(tmp_path / "nginx.json", [
        _nginx("2026-11-27T12:57:39+00:00", ip="192.168.50.20"),  # Locust trước lượt: bỏ
        _nginx("2026-11-27T12:57:41+00:00", ip="192.168.50.20"),  # Locust trong lượt: bỏ (exclude)
        _nginx("2026-11-27T12:57:41+00:00"),
        _nginx("2026-11-27T13:20:01+00:00"),
    ])])
    alerts = ev.load_alerts([_write_lines(tmp_path / "alerts.json", [
        _alert("2026-11-27T19:57:44.500+0700", "100200", 5),   # mức thấp: không tính
        _alert("2026-11-27T19:57:46.200+0700", "100210", 10),
        _alert("2026-11-27T20:30:00.000+0700", "100210", 10),  # quá 5 phút sau lượt 2: không tính
    ])])
    ar_file = tmp_path / "ar.log"
    ar_file.write_text(
        "2026-11-27T12:57:46Z block_ip.sh: ADD: chặn 192.168.50.10 — reload nginx thành công\n"
        "2026-11-27T13:12:46Z block_ip.sh: REMOVE: gỡ chặn 192.168.50.10 — reload nginx thành công\n"
        "rác không đúng mẫu\n", encoding="utf-8")
    ar = ev.load_ar([str(ar_file)])

    res = ev.timing(measure, nginx, alerts, ar, {"192.168.50.20"})
    r1, r2 = res["runs"]
    assert r1["t0"] == "2026-11-27T12:57:40Z"
    assert r1["nginx_first_req"] == "2026-11-27T12:57:41Z"  # request của Locust bị bỏ qua
    assert r1["detected"] and r1["alert_rule"] == "100210"
    assert r1["t0_to_alert_s"] == 6.2
    assert r1["response_action"] == "ADD" and r1["t0_to_response_s"] == 6.0
    assert r1["alert_to_response_s"] == 0.0  # cùng giây (AR log chỉ ghi tới giây)
    assert not r2["detected"] and r2["response_ts"] is None
    s = res["summary"]["kb1"]["after"]
    assert (s["runs"], s["detected"], s["detection_rate"]) == (2, 1, 0.5)


def test_timing_window_stops_at_next_run(tmp_path):
    # Cảnh báo đến sau khi lượt kế tiếp đã bắt đầu phải tính cho lượt kế tiếp, không cho lượt trước.
    measure = {"data": {"kb2": {"after": {"runs": [
        {"run": 1, "started_utc": "2026-11-27T10:00:00Z", "duration_s": 5},
        {"run": 2, "started_utc": "2026-11-27T10:00:10Z", "duration_s": 5},
    ]}}}}
    alerts = ev.load_alerts([_write_lines(tmp_path / "a.json", [_alert("2026-11-27T10:00:12Z", "100220", 10)])])
    res = ev.timing(measure, [], alerts, [], set())
    assert [r["detected"] for r in res["runs"]] == [False, True]
    assert res["runs"][0]["nginx_first_req"] is None


def test_timing_back_to_back_runs(tmp_path):
    # Lặp lại lượt KB4-Before thật trên lab: các lượt cách nhau ~2 s, nginx/AR chỉ ghi tới giây. Lượt 3 bị khóa
    # nên không leo quyền, không có cảnh báo; cảnh báo 43.496 của lượt 2 không được tính cho lượt 3, dòng LOCK
    # cùng giây 43 cũng không.
    runs = [{"run": 1, "started_utc": "2026-11-28T15:34:39.342Z", "duration_s": 0.35},
            {"run": 2, "started_utc": "2026-11-28T15:34:41.466Z", "duration_s": 0.32},
            {"run": 3, "started_utc": "2026-11-28T15:34:43.567Z", "duration_s": 0.19}]
    measure = {"data": {"kb4": {"before": {"runs": runs}}}}
    nginx = ev.load_nginx([_write_lines(tmp_path / "n.json", [
        _nginx("2026-11-28T15:34:39+00:00"), _nginx("2026-11-28T15:34:41+00:00"),
        _nginx("2026-11-28T15:34:43+00:00"),
    ])])
    alerts = ev.load_alerts([_write_lines(tmp_path / "a.json", [
        _alert("2026-11-28T15:34:39.691+0000", "100261", 12),
        _alert("2026-11-28T15:34:43.496+0000", "100261", 12),
    ])])
    arf = tmp_path / "ar.log"
    arf.write_text("2026-11-28T15:34:39Z revoke_session.sh: LOCK: rule 100261 (role_change) — khóa user=21\n"
                   "2026-11-28T15:34:43Z revoke_session.sh: LOCK: rule 100261 (role_change) — khóa user=21\n",
                   encoding="utf-8")
    res = ev.timing(measure, nginx, alerts, ev.load_ar([str(arf)]), set())
    assert [r["detected"] for r in res["runs"]] == [True, True, False]
    assert [r["response_ts"] for r in res["runs"]] == ["2026-11-28T15:34:39Z", "2026-11-28T15:34:43Z", None]
    assert res["runs"][1]["t0_to_alert_s"] == 2.03
    assert res["summary"]["kb4"]["before"]["detected"] == 2


def test_alerts_gz_and_rule_filter(tmp_path):
    gz = tmp_path / "ossec-alerts-27.json.gz"
    with gzip.open(gz, "wt", encoding="utf-8") as f:
        f.write(json.dumps(_alert("2026-11-27T10:00:01Z", "100261", 12)) + "\n")
        f.write('{"bị cắt giữa chừng\n')
    alerts = ev.load_alerts([str(gz)])
    assert [a["rule_id"] for a in alerts] == ["100261"]
    measure = {"data": {"kb2": {"after": {"runs": [{"run": 1, "started_utc": "2026-11-27T10:00:00Z",
                                                    "duration_s": 5}]}}}}
    # 100261 không phải luật của KB2 → KB2 không được tính là phát hiện.
    assert ev.timing(measure, [], alerts, [], set())["runs"][0]["detected"] is False


def test_false_positives(tmp_path):
    nginx = ev.load_nginx([_write_lines(tmp_path / "n.json", [
        _nginx("2026-12-01T03:00:01Z", ip="192.168.50.20", status=200),
        _nginx("2026-12-01T03:00:02Z", ip="192.168.50.20", status=403),
        _nginx("2026-12-01T03:00:03Z", ip="192.168.50.20", status=429),
        _nginx("2026-12-01T03:00:04Z", ip="192.168.50.20", status=200),
        _nginx("2026-12-01T03:00:05Z", ip="192.168.50.10", status=403),  # IP khác: bỏ
        _nginx("2026-12-01T04:00:00Z", ip="192.168.50.20", status=403),  # ngoài khoảng: bỏ
    ])])
    alerts = ev.load_alerts([_write_lines(tmp_path / "a.json", [
        _alert("2026-12-01T10:00:02.000+0700", "100210", 10),
        _alert("2026-12-01T10:00:03.000+0700", "100202", 8),
    ])])
    arf = tmp_path / "ar.log"
    arf.write_text("2026-12-01T03:00:02Z block_ip.sh: ADD: chặn 192.168.50.20 — reload nginx thành công\n"
                   "2026-12-01T03:00:03Z block_ip.sh: INFO: 192.168.50.20 không có trong blocklist\n",
                   encoding="utf-8")
    res = ev.false_positives(ev.parse_ts("2026-12-01T03:00:00Z"), ev.parse_ts("2026-12-01T03:11:00Z"),
                             {"192.168.50.20"}, nginx, alerts, ev.load_ar([str(arf)]))
    assert (res["requests"], res["blocked_403"], res["rate_limited_429"]) == (4, 1, 1)
    assert res["blocked_pct"] == 25.0
    assert res["alerts_level_ge_10"] == 1 and res["alerts_by_rule"] == {"100210": 1}
    assert res["ar_by_action"] == {"ADD": 1}


def test_eval_cli_timing(tmp_path, capsys):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"data": {"kb4": {"before": {"runs": [
        {"run": 1, "started_utc": "2026-11-27T10:00:00Z", "duration_s": 1}]}}}}), encoding="utf-8")
    al = _write_lines(tmp_path / "a.json", [_alert("2026-11-27T10:00:00.400Z", "100261", 12)])
    arf = tmp_path / "ar.log"
    arf.write_text("2026-11-27T10:00:01Z revoke_session.sh: LOCK: rule 100261 (role_change) — khóa tài khoản "
                   "user=21 thành công\n", encoding="utf-8")
    out = tmp_path / "t.json"
    assert ev.main(["timing", "--measure", str(m), "--alerts", al, "--ar", str(arf), "--out", str(out)]) == 0
    res = json.loads(out.read_text(encoding="utf-8"))
    assert res["summary"]["kb4"]["before"]["detected"] == 1
    assert res["runs"][0]["response_action"] == "LOCK"
    assert "kb4" in capsys.readouterr().out


HEADER = ('"Type","Name","Request Count","Failure Count","Median Response Time","Average Response Time",'
          '"Min Response Time","Max Response Time","Average Content Size","Requests/s","Failures/s",'
          '"50%","66%","75%","80%","90%","95%","98%","99%","99.9%","99.99%","100%"')


def _stats(path, rows):
    lines = [HEADER]
    for typ, name, req, fail, p95 in rows:
        lines.append(f'"{typ}","{name}",{req},{fail},10,10,1,100,5,1.0,0.0,10,10,10,10,10,{p95},10,10,10,10,10')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_compare_p95(tmp_path, capsys):
    b = [_stats(tmp_path / f"b{i}_stats.csv", [("POST", "/api/auth/login", 100, 0, p),
                                                ("", "Aggregated", 500, 0, p - 100)]) for i, p in
         enumerate([400, 500, 450])]
    a = [_stats(tmp_path / f"a{i}_stats.csv", [("POST", "/api/auth/login", 100, 1, p),
                                                ("GET", "/api/orders", 0, 0, "N/A"),
                                                ("", "Aggregated", 500, 1, p - 100)]) for i, p in
         enumerate([540, 470, 500])]
    rows = cp.compare(cp.aggregate(b), cp.aggregate(a))
    login = next(r for r in rows if r["endpoint"] == "POST /api/auth/login")
    assert login["before"]["p95"] == {"n": 3, "median": 450.0, "min": 400.0, "max": 500.0}
    assert login["after"]["p95"]["median"] == 500.0
    assert (login["delta_ms"], login["delta_pct"]) == (50.0, 11.1)
    assert login["after"]["fail_pct"] == 1.0
    assert rows[-1]["endpoint"] == "Aggregated"
    assert all(r["endpoint"] != "GET /api/orders" for r in rows)  # 0 request: bỏ
    assert cp.main(["--before", *b, "--after", *a]) == 0
    assert "Aggregated" in capsys.readouterr().out
