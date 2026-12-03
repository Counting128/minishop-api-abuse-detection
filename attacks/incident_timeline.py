"""Incident timeline (H3 tuần 8): diễn biến một lượt đo tiêu biểu của mỗi KB, mốc tính bằng giây kể từ t0.

Nguồn (cùng bộ file với attacks/eval_wazuh.py, nằm trong reports/Tuan8/, xem README.md ở đó):
  - measure.py      : t0 (lúc lượt bắt đầu, mili giây) và thời lượng lượt
  - alerts.json     : mọi cảnh báo Wazuh (cả mức thấp), kèm data.timestamp = mốc sự kiện gốc trong app.json
  - nginx.json      : request/response ở cổng vào (chỉ ghi tới giây)
  - active-responses: dòng ADD / REVOKE / LOCK (chỉ ghi tới giây)

Nguồn chỉ ghi tới giây được in dạng khoảng "a–b" (mốc thật nằm trong khoảng đó). Bảng chỉ có số giây kể từ t0,
không có ngày giờ, nên đưa thẳng được vào báo cáo gửi cô.

Lượt tiêu biểu mặc định = lượt có t0 → cảnh báo gần trung vị nhất của ô đó (lượt không phát hiện thì lấy lượt
đầu). Chọn lượt khác bằng --pick kb:state:run.

  python3 attacks/incident_timeline.py \\
    --measure $T/1_do_tan_cong/measure_before.json $T/1_do_tan_cong/measure_after.json \\
              $T/1_do_tan_cong/measure_after_h6.json:after_h6 \\
              $T/1_do_tan_cong/measure_after_kb2_lock.json:after_lock \\
    --nginx $T/2_log_lab/nginx.json.gz --alerts $T/2_log_lab/alerts_minishop.json --ar $T/2_log_lab/ar_log.txt \\
    --out $T/4_ket_qua/incident_timeline.json --md $T/4_ket_qua/incident_timeline.md
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import statistics
import sys
from datetime import datetime, timedelta
from pathlib import Path

_spec = importlib.util.spec_from_file_location("eval_wazuh", Path(__file__).with_name("eval_wazuh.py"))
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)

DEFAULT_PICKS = ["kb1:after", "kb2:after_lock", "kb3b:after_h6", "kb4:after_h6", "kb4:before"]
ATTACKER_IP = "192.168.50.10"

# Request mà control của app từ chối ngay (After): (method, tiền tố path, status)
CONTROL = {
    "kb2": ("GET", "/api/orders/", {404}),
    "kb3b": ("POST", "/auth/refresh", {401}),
    "kb4": ("PATCH", "/api/me", {422}),
}
# Response cho thấy active response đã có tác dụng
EFFECT = {"ADD": {403}, "REVOKE": {401}, "LOCK": {401, 403}}
TITLE = {
    "kb1": "KB1 Credential stuffing",
    "kb2": "KB2 BOLA (đọc đơn hàng người khác)",
    "kb3b": "KB3b Dùng lại refresh token bị đánh cắp",
    "kb4": "KB4 Mass assignment (tự nâng role)",
}


def load_nginx_full(paths: list[str]) -> list[dict]:
    """Như ev.load_nginx nhưng giữ cả method (cần để nhận ra PATCH /api/me, POST /auth/refresh)."""
    out = []
    for rec in ev._json_lines(paths):
        if rec.get("log_type") not in (None, "nginx") or "timestamp" not in rec:
            continue
        try:
            ts = ev.parse_ts(str(rec["timestamp"]))
        except ValueError:
            continue
        out.append({"ts": ts, "src_ip": rec.get("src_ip"), "status": rec.get("status"),
                    "method": rec.get("method"), "path": (rec.get("path") or "").split("?")[0]})
    out.sort(key=lambda r: r["ts"])
    return out


def _off(t0: datetime, ts: datetime) -> float:
    return round((ts - t0).total_seconds(), 2)


def _off_s(t0: datetime, ts: datetime) -> list[float]:
    """Nguồn ghi tới giây: mốc thật nằm trong [ts, ts + 1 s), cắt phần trước t0."""
    return [max(0.0, _off(t0, ts)), max(0.0, _off(t0, ts + timedelta(seconds=1)))]


def pick_runs(timing_rows: list[dict], picks: list[str]) -> list[dict]:
    chosen = []
    for spec in picks:
        parts = spec.split(":")
        kb, state = parts[0], parts[1]
        rows = [r for r in timing_rows if r["kb"] == kb and r["state"] == state]
        if not rows:
            print(f"Không có lượt nào cho {kb}:{state}", file=sys.stderr)
            continue
        if len(parts) > 2:
            rows = [r for r in rows if str(r["run"]) == parts[2]]
            if not rows:
                print(f"Không có lượt {spec}", file=sys.stderr)
                continue
            chosen.append(rows[0])
            continue
        det = [r for r in rows if r["t0_to_alert_s"] is not None]
        if not det:
            chosen.append(rows[0])
            continue
        med = statistics.median(r["t0_to_alert_s"] for r in det)
        chosen.append(min(det, key=lambda r: (abs(r["t0_to_alert_s"] - med), r["run"])))
    return chosen


def build_timeline(row: dict, run: dict, next_start: datetime | None, nginx: list[dict],
                   alerts_all: list[dict], ar: list[dict]) -> dict:
    """row: một dòng của ev.timing()["runs"]; run: dòng tương ứng của ev.collect_runs()."""
    t0, end = run["start"], run["end"]
    stop = next_start if next_start and next_start > t0 else end + timedelta(seconds=5)
    floor0 = t0.replace(microsecond=0)
    ev_rows: list[dict] = []

    def add(src, desc, at, precise=True, not_before=None):
        """not_before: mốc (giây từ t0) mà sự kiện chắc chắn không thể xảy ra trước, theo quan hệ nhân quả
        (vd phản ứng chạy sau cảnh báo). Dùng để thu hẹp khoảng của nguồn chỉ ghi tới giây."""
        if precise:
            t, rng = _off(t0, at), None
            key = t
        else:
            lo, hi = _off_s(t0, at)
            if not_before is not None and lo < not_before <= hi:
                lo = not_before
            t, rng = None, [lo, hi]
            key = lo + 0.001  # đứng sau mốc chính xác bằng nó (vd t0, cảnh báo)
        ev_rows.append({"source": src, "event": desc, "t": t, "t_range": rng, "_sort": key})
        return rng[0] if rng else t

    add("measure.py", "Kali bắt đầu lượt tấn công (t0)", t0)

    reqs = [r for r in nginx if floor0 <= r["ts"] < stop and r["src_ip"] == ATTACKER_IP]
    if reqs:
        add("nginx.json", f"Request đầu tiên tới cổng vào: {reqs[0]['method']} {reqs[0]['path']} → "
                          f"{reqs[0]['status']}", reqs[0]["ts"], precise=False)

    # Sự kiện app (qua cảnh báo mức thấp) thuộc lượt, gán theo mốc sự kiện gốc
    mine = [a for a in alerts_all
            if a.get("event_ts") is not None and floor0 <= a["event_ts"] < stop
            and (a.get("srcip") in (None, ATTACKER_IP))]
    mine.sort(key=lambda a: a["event_ts"])
    high = None
    if row.get("alert_rule"):
        high = next((a for a in mine if a["rule_id"] == row["alert_rule"]), None)
    if mine:
        first = mine[0]
        add("app.json", f"App ghi sự kiện đầu tiên: {_short(first['description'])} (luật {first['rule_id']}, mức "
                        f"{first['level']})", first["event_ts"])
    alert_t = None
    if high:
        if row["kb"] in ("kb1", "kb2"):  # luật theo ngưỡng: nêu số sự kiện đã tích lại
            before = [a for a in mine if a["event_ts"] <= high["event_ts"] and a["level"] < ev.ALERT_MIN_LEVEL]
            what = f"Sự kiện làm luật {high['rule_id']} vượt ngưỡng (sau {len(before)} sự kiện mức thấp của lượt)"
        else:
            what = f"App ghi sự kiện gây cảnh báo {high['rule_id']}"
        add("app.json", what, high["event_ts"])
        alert_t = add("alerts.json", f"Wazuh ra cảnh báo {high['rule_id']} mức {high['level']}: "
                                     f"{_short(high['description'])}", high["ts"])

    ctl = CONTROL.get(row["kb"])
    if ctl:
        method, prefix, codes = ctl
        hit = next((r for r in reqs if r["method"] == method and r["path"].startswith(prefix)
                    and r["status"] in codes), None)
        if hit:
            n = sum(1 for r in reqs if r["method"] == method and r["path"].startswith(prefix)
                    and r["status"] in codes)
            add("nginx.json", f"Control của app từ chối: {method} {hit['path']} → {hit['status']} "
                              f"({n} request trong lượt)", hit["ts"], precise=False)

    resp = None
    if row.get("response_ts"):
        resp_ts = ev.parse_ts(row["response_ts"])
        resp = next((x for x in ar if x["ts"] == resp_ts and x["action"] == row["response_action"]), None)
        resp_t = add("active-responses.log", f"Active response {row['response_action']}: "
                     f"{resp['msg'] if resp else ''}".rstrip(": "), resp_ts, precise=False, not_before=alert_t)
        codes = EFFECT.get(row["response_action"], set())
        after = [r for r in reqs if r["ts"] >= resp_ts and r["status"] in codes]
        if after:
            add("nginx.json", f"Request đầu tiên bị chặn sau phản ứng: {after[0]['method']} {after[0]['path']} → "
                              f"{after[0]['status']} ({len(after)} request bị {'/'.join(map(str, sorted(codes)))} "
                              f"tới hết lượt)", after[0]["ts"], precise=False, not_before=resp_t)

    add("measure.py", "Kết thúc lượt (script tấn công thoát)", end)
    ev_rows.sort(key=lambda e: e["_sort"])
    for e in ev_rows:
        del e["_sort"]
    return {"kb": row["kb"], "state": row["state"], "run": row["run"], "detected": row["detected"],
            "t0_to_alert_s": row["t0_to_alert_s"], "events": ev_rows}


def _short(desc: str) -> str:
    """Bỏ tiền tố "Mini shop: " và phần chi tiết sau " — " (family id, ngưỡng...) cho bảng gọn."""
    desc = desc.removeprefix("Mini shop: ")
    if "CẢNH BÁO" in desc:
        desc = desc.split(" — ")[0]
    return desc


def _fmt(e: dict) -> str:
    if e["t"] is not None:
        return f"{e['t']:.2f}".replace(".", ",")
    a, b = e["t_range"]
    return f"{a:.2f}–{b:.2f}".replace(".", ",")


STATE_NAME = {"before": "Before", "after": "After", "after_h6": "After + H6", "after_lock": "After (khóa tài khoản)"}


def to_markdown(timelines: list[dict]) -> str:
    out = []
    for tl in timelines:
        out.append(f"**{TITLE.get(tl['kb'], tl['kb'])}, {STATE_NAME.get(tl['state'], tl['state'])}** "
                   f"(lượt {tl['run']} trên 10)\n")
        out.append("| Giây kể từ t0 | Nguồn | Diễn biến |")
        out.append("| --- | --- | --- |")
        for e in tl["events"]:
            out.append(f"| {_fmt(e)} | `{e['source']}` | {e['event'].replace('|', '/')} |")
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--measure", nargs="+", required=True)
    p.add_argument("--nginx", nargs="*", default=[])
    p.add_argument("--alerts", nargs="*", default=[])
    p.add_argument("--ar", nargs="*", default=[])
    p.add_argument("--pick", nargs="*", default=DEFAULT_PICKS, help="kb:state hoặc kb:state:run")
    p.add_argument("--out", default=None, help="ghi JSON")
    p.add_argument("--md", default=None, help="ghi bảng Markdown")
    a = p.parse_args(argv)

    measure = ev.load_measures(a.measure)
    nginx = load_nginx_full(a.nginx)
    alerts_high = ev.load_alerts(a.alerts)
    alerts_all = ev.load_alerts(a.alerts, min_level=0)
    ar = ev.load_ar(a.ar)
    res = ev.timing(measure, ev.load_nginx(a.nginx), alerts_high, ar, set())
    runs = ev.collect_runs(measure)
    key = lambda r: (r["kb"], r["state"], r["run"])  # noqa: E731
    idx = {key(r): i for i, r in enumerate(runs)}

    timelines = []
    for row in pick_runs(res["runs"], a.pick):
        i = idx[key(row)]
        nxt = runs[i + 1]["start"] if i + 1 < len(runs) else None
        timelines.append(build_timeline(row, runs[i], nxt, nginx, alerts_all, ar))

    md = to_markdown(timelines)
    print(md)
    if a.out:
        Path(a.out).write_text(json.dumps(timelines, ensure_ascii=False, indent=2), encoding="utf-8")
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
