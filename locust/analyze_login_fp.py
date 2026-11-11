#!/usr/bin/env python3
"""Phân tích báo động nhầm của các ngưỡng KB1 từ app.json sau một lượt Locust (docs/behavior-module.md §2).

Thay vì chạy lại Locust cho từng giá trị ngưỡng, đọc log `auth` của lượt chạy rồi tính trực tiếp trên cửa sổ trượt:

  1) stuffing_suspect — số username KHÔNG TỒN TẠI khác nhau nhiều nhất mà một IP gửi trong một cửa sổ --kb1-window
     (mặc định 600 s). Ngưỡng T báo nhầm khi và chỉ khi giá trị này >= T, nên một lượt chạy trả lời cho mọi T.
  2) login_fail_global — số login sai (unknown_user + wrong_password, mọi IP) nhiều nhất trong một cửa sổ
     --global-window (mặc định 60 s).

Cách đếm khớp backend/app/behavior.py: sorted set theo thời gian, cửa sổ (now - window, now].
Chỉ dùng thư viện chuẩn, chạy trên Web Server:

    python3 locust/analyze_login_fp.py --since 2026-11-11T02:00:00Z
    python3 locust/analyze_login_fp.py --since ... --until ... --src-ip 192.168.50.20 --log /var/log/minishop/app.json

Lượt chạy phải dài hơn cửa sổ (>= 11 phút cho 600 s) thì con số "nhiều nhất trong một cửa sổ" mới là trạng thái ổn
định; ngắn hơn thì chỉ là cận dưới.
"""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

FAIL_RESULTS = ("unknown_user", "wrong_password")


def parse_ts(value: str) -> float:
    """ISO 8601 → epoch. Không ghi múi giờ thì hiểu là UTC (log luôn là UTC), KHÔNG phải giờ địa phương của máy:
    gõ thiếu chữ Z ở --since mà hiểu theo giờ máy thì mốc lệch nhiều giờ và gộp nhầm cả các lượt chạy trước."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def max_distinct_in_window(events: list[tuple[float, str]], window: float) -> int:
    """events = [(t, khóa)] đã sắp theo t. Số khóa khác nhau nhiều nhất trong một cửa sổ (t - window, t]."""
    last_seen: dict[str, float] = {}
    best = 0
    for t, key in events:
        last_seen[key] = t
        for k in [k for k, seen in last_seen.items() if seen <= t - window]:
            del last_seen[k]
        best = max(best, len(last_seen))
    return best


def max_count_in_window(times: list[float], window: float) -> int:
    """times đã sắp tăng dần. Số sự kiện nhiều nhất trong một cửa sổ (t - window, t]."""
    best = start = 0
    for end, t in enumerate(times):
        while times[start] <= t - window:
            start += 1
        best = max(best, end - start + 1)
    return best


def load_auth(path: Path, since: float, until: float, src_ip: str | None) -> list[dict]:
    records = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            if '"log_type":"auth"' not in line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("action") != "login":
                continue
            t = parse_ts(record["timestamp"])
            if not since <= t < until:
                continue
            if src_ip is not None and record.get("src_ip") != src_ip:
                continue
            record["_t"] = t
            records.append(record)
    records.sort(key=lambda r: r["_t"])
    return records


def analyze(records: list[dict], kb1_window: float, global_window: float) -> dict:
    results: dict[str, int] = defaultdict(int)
    unknown_by_ip: dict[str, list[tuple[float, str]]] = defaultdict(list)
    fail_times: list[float] = []
    for r in records:
        result = r.get("login_result") or "?"
        results[result] += 1
        if result == "unknown_user":
            unknown_by_ip[r.get("src_ip") or "?"].append((r["_t"], r.get("username") or ""))
        if result in FAIL_RESULTS:
            fail_times.append(r["_t"])
    per_ip = {ip: max_distinct_in_window(events, kb1_window) for ip, events in unknown_by_ip.items()}
    return {
        "span_s": records[-1]["_t"] - records[0]["_t"] if records else 0.0,
        "results": dict(results),
        "distinct_unknown_total": len({u for events in unknown_by_ip.values() for _, u in events}),
        "kb1_max_per_ip": per_ip,
        "kb1_max": max(per_ip.values(), default=0),
        "global_max": max_count_in_window(fail_times, global_window),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phân tích báo động nhầm ngưỡng KB1 từ app.json.")
    parser.add_argument("--log", default="/var/log/minishop/app.json")
    parser.add_argument("--since", required=True, help="mốc đầu, UTC ISO 8601 (vd 2026-11-11T02:00:00Z)")
    parser.add_argument("--until", default=None, help="mốc cuối (mặc định: hết file)")
    parser.add_argument("--src-ip", default=None, help="chỉ tính login từ IP này (vd IP của Client chạy Locust)")
    parser.add_argument("--kb1-window", type=float, default=600.0)
    parser.add_argument("--global-window", type=float, default=60.0)
    parser.add_argument("--thresholds", default="3,5,8,10,15,20", help="các ngưỡng KB1 muốn đối chiếu")
    args = parser.parse_args(argv)

    until = parse_ts(args.until) if args.until else float("inf")
    records = load_auth(Path(args.log), parse_ts(args.since), until, args.src_ip)
    if not records:
        print("Không có dòng auth login nào trong khoảng đã chọn.")
        return 1
    out = analyze(records, args.kb1_window, args.global_window)

    first, last = (datetime.fromtimestamp(records[i]["_t"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") for i in (0, -1))
    print(f"Khoảng có dữ liệu : {first} → {last} = {out['span_s']:.0f} s ({len(records)} lần login)")
    if out["span_s"] < args.kb1_window:
        print(f"  ! ngắn hơn cửa sổ {args.kb1_window:.0f} s: các số 'nhiều nhất trong cửa sổ' chỉ là cận dưới")
    for name in sorted(out["results"]):
        print(f"  {name:<15}: {out['results'][name]}")
    print(f"Username không tồn tại khác nhau (cả lượt): {out['distinct_unknown_total']}")
    print(f"KB1  nhiều nhất trong một cửa sổ {args.kb1_window:.0f} s, theo IP: {out['kb1_max']}")
    for ip, value in sorted(out["kb1_max_per_ip"].items()):
        print(f"       {ip}: {value}")
    print(f"Tổng login sai nhiều nhất trong một cửa sổ {args.global_window:.0f} s: {out['global_max']}")
    print("Ngưỡng KB1 -> có báo nhầm với lượt này không:")
    for threshold in (int(x) for x in args.thresholds.split(",")):
        verdict = "BÁO NHẦM" if out["kb1_max"] >= threshold else "không"
        print(f"  {threshold:>3}: {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
