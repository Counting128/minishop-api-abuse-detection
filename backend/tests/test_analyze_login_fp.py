"""Test locust/analyze_login_fp.py: phép đếm cửa sổ trượt phải khớp cách đếm của app/behavior.py."""

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "locust" / "analyze_login_fp.py"
spec = importlib.util.spec_from_file_location("analyze_login_fp", SCRIPT)
fp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fp)


def test_timestamp_without_zone_is_utc_not_local_time():
    # Lỗi gặp trên lab 2026-11-11: gõ --since thiếu "Z" bị hiểu theo giờ máy → gộp nhầm các lượt chạy trước.
    assert fp.parse_ts("2026-11-10T19:05:02") == fp.parse_ts("2026-11-10T19:05:02Z")
    assert fp.parse_ts("2026-11-10T19:05:02+07:00") == fp.parse_ts("2026-11-10T12:05:02Z")


def test_distinct_counts_each_key_once_and_expires_by_last_seen():
    # a lặp lại không tăng số đếm; b rơi khỏi cửa sổ 10 s khi tới t=12 (lần cuối thấy b là t=1).
    events = [(0, "a"), (1, "b"), (5, "a"), (9, "c"), (12, "d")]
    assert fp.max_distinct_in_window(events, 10) == 3
    assert fp.max_distinct_in_window([], 10) == 0


def test_window_is_open_on_the_old_side():
    # Giống ZREMRANGEBYSCORE(-inf, now - window): phần tử đúng bằng now - window bị loại.
    assert fp.max_distinct_in_window([(0, "a"), (10, "b")], 10) == 1
    assert fp.max_count_in_window([0, 10], 10) == 1
    assert fp.max_count_in_window([0, 9.9, 10], 10) == 2


def test_analyze_separates_unknown_from_wrong_password(tmp_path):
    def line(ts, ip, username, result, log_type="auth", action="login"):
        return json.dumps({"timestamp": ts, "log_type": log_type, "src_ip": ip, "action": action,
                           "username": username, "login_result": result}, separators=(",", ":"))

    log = tmp_path / "app.json"
    log.write_text("\n".join([
        line("2026-11-11T02:00:00.000Z", "10.0.0.1", "ghost1", "unknown_user"),
        line("2026-11-11T02:00:01.000Z", "10.0.0.1", "ghost2", "unknown_user"),
        line("2026-11-11T02:00:02.000Z", "10.0.0.1", "alice", "wrong_password"),
        line("2026-11-11T02:00:03.000Z", "10.0.0.2", "ghost3", "unknown_user"),
        line("2026-11-11T02:00:04.000Z", "10.0.0.1", "alice", "success"),
        line("2026-11-11T02:00:05.000Z", "10.0.0.1", "alice", None, action="refresh"),
        line("2026-11-11T01:00:00.000Z", "10.0.0.1", "old", "unknown_user"),
    ]) + "\n", encoding="utf-8")

    records = fp.load_auth(log, fp.parse_ts("2026-11-11T02:00:00Z"), float("inf"), None)
    out = fp.analyze(records, 600, 60)

    assert out["results"] == {"unknown_user": 3, "wrong_password": 1, "success": 1}
    assert out["kb1_max_per_ip"] == {"10.0.0.1": 2, "10.0.0.2": 1}
    assert out["kb1_max"] == 2
    assert out["global_max"] == 4

    only_one_ip = fp.load_auth(log, fp.parse_ts("2026-11-11T02:00:00Z"), float("inf"), "10.0.0.2")
    assert fp.analyze(only_one_ip, 600, 60)["kb1_max"] == 1
