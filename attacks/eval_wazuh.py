#!/usr/bin/env python3
"""Đánh giá phát hiện từ log thật (tuần 8, đề cương mục 7): tỷ lệ phát hiện, thời gian cảnh báo/phản ứng, false positive.

Hai lệnh con, cùng đọc ba loại log đã chép về máy (không SSH, không cần quyền gì lúc chạy):

  - nginx.json            Web Server: /var/log/minishop/nginx.json (mốc request đầu tiên của kẻ tấn công)
  - alerts.json           Wazuh Server: /var/ossec/logs/alerts/alerts.json (cần sudo; bản cũ đã xoay vòng nằm ở
                          /var/ossec/logs/alerts/<năm>/<Tháng>/ossec-alerts-<ngày>.json.gz — truyền được cả .gz)
  - active-responses.log  Web Server: /var/ossec/logs/active-responses.log (cần sudo)

1) timing — đọc file JSON do attacks/measure.py ghi (mỗi lượt có started_utc, duration_s) và với mỗi lượt tính:
     t0       = lúc lượt bắt đầu (started_utc, mili giây); nginx.json dùng để xác nhận có request của lượt
     alert    = cảnh báo đầu tiên mức >= 10 thuộc luật của KB đó, trong cửa sổ [t0, t0 + 300 s]
                (dừng sớm ở lúc lượt kế tiếp bắt đầu, để không tính nhầm cảnh báo của lượt sau)
     response = dòng ADD/REVOKE/LOCK đầu tiên trong active-responses.log kể từ giây của cảnh báo, cùng cửa sổ
   "Phát hiện" = có alert trong 5 phút (đề cương mục 7). In tỷ lệ phát hiện và trung vị + min/max của
   t0→alert, t0→response, alert→response cho mỗi KB × trạng thái.

     python3 attacks/eval_wazuh.py timing --measure reports/Tuan8/measure_after.json \
         --nginx reports/Tuan8/nginx.json --alerts reports/Tuan8/alerts.json \
         --ar reports/Tuan8/active-responses.log --out reports/Tuan8/timing_after.json

2) fp — một khoảng thời gian CHỈ có traffic hợp lệ (Locust), đếm mọi thứ hệ thống làm nhầm:
   cảnh báo mức >= 10, lệnh active response, request của IP Locust bị 403 (chặn IP) / 429 (rate limit).

     python3 attacks/eval_wazuh.py fp --since 2026-12-01T03:00:00Z --until 2026-12-01T03:11:00Z \
         --client-ip 192.168.50.20 --nginx ... --alerts ... --ar ... --out reports/Tuan8/fp_after.json

Chỉ dùng thư viện chuẩn (chạy được trên Kali, máy dev hay Web Server).
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import statistics
import sys
from datetime import datetime, timedelta, timezone

DETECT_WINDOW_S = 300.0  # đề cương mục 7: cảnh báo mức >= 10 trong vòng 5 phút
ALERT_MIN_LEVEL = 10

# Luật "phát hiện" của từng KB (deploy/wazuh/minishop_rules.xml, chỉ luật mức >= 10) và hành động active
# response tương ứng (deploy/wazuh/ar-config.xml: 100210/100241 -> block_ip.sh ADD, 100220 -> REVOKE (LOCK từ tuần 8),
# 100261 -> LOCK). 100230 (KB3b) không gắn active response: API tự khai tử family. 100231 (KB3b) và 100262
# (KB4) thêm tuần 8 (H6) cho lần thử bị control chặn ở After, chỉ cảnh báo.
KB_RULES = {
    "kb1": {"rules": {"100210", "100211", "100241"}, "actions": {"ADD"}},
    "kb2": {"rules": {"100220"}, "actions": {"REVOKE", "LOCK"}},  # LOCK từ tuần 8 (trước đó REVOKE)
    "kb3b": {"rules": {"100230", "100231"}, "actions": set()},
    "kb4": {"rules": {"100261", "100262"}, "actions": {"LOCK"}},
}

AR_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<script>[\w.-]+):\s*(?P<action>[A-Z]+):\s*(?P<msg>.*)$"
)
_TZ_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")


# --- Đọc mốc thời gian ---

def parse_ts(value: str) -> datetime:
    """ISO 8601 -> datetime có múi giờ (UTC nếu không ghi). Nhận 'Z', '+07:00' và '+0700' (alerts.json)."""
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = _TZ_NO_COLON.sub(r"\1:\2", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _open(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def _json_lines(paths: list[str]):
    for path in paths:
        with _open(path) as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue  # dòng bị cắt giữa chừng khi chép file đang ghi


# --- Nạp ba loại log ---

def load_nginx(paths: list[str]) -> list[dict]:
    """Dòng access log JSON của Nginx: [{ts, src_ip, status, path}], sắp theo thời gian."""
    out = []
    for rec in _json_lines(paths):
        if rec.get("log_type") not in (None, "nginx") or "timestamp" not in rec:
            continue
        try:
            ts = parse_ts(str(rec["timestamp"]))
        except ValueError:
            continue
        out.append({"ts": ts, "src_ip": rec.get("src_ip"), "status": rec.get("status"),
                    "path": rec.get("path")})
    out.sort(key=lambda r: r["ts"])
    return out


def load_alerts(paths: list[str], min_level: int = ALERT_MIN_LEVEL) -> list[dict]:
    """Cảnh báo Wazuh mức >= min_level: [{ts, rule_id, level, description, srcip}], sắp theo thời gian."""
    out = []
    for rec in _json_lines(paths):
        rule = rec.get("rule") or {}
        try:
            level = int(rule.get("level", 0))
        except (TypeError, ValueError):
            continue
        if level < min_level or "timestamp" not in rec:
            continue
        try:
            ts = parse_ts(str(rec["timestamp"]))
        except ValueError:
            continue
        data = rec.get("data") or {}
        # Mốc của chính sự kiện gây ra cảnh báo (trường timestamp của dòng log gốc, app.json ghi tới mili giây).
        # Wazuh có thể ra cảnh báo chậm vài giây so với sự kiện, nên gán cảnh báo cho lượt đo theo mốc này.
        event_ts = None
        if data.get("timestamp"):
            try:
                event_ts = parse_ts(str(data["timestamp"]))
            except ValueError:
                event_ts = None
        out.append({"ts": ts, "rule_id": str(rule.get("id")), "level": level,
                    "description": rule.get("description", ""),
                    "srcip": data.get("srcip") or data.get("src_ip"), "event_ts": event_ts})
    out.sort(key=lambda r: r["ts"])
    return out


def load_ar(paths: list[str]) -> list[dict]:
    """Dòng active-responses.log của block_ip.sh / revoke_session.sh: [{ts, script, action, msg}]."""
    out = []
    for path in paths:
        with _open(path) as f:
            for line in f:
                m = AR_LINE.match(line.strip())
                if not m:
                    continue  # dòng của script khác (vd firewall-drop mặc định) hoặc không đúng mẫu
                try:
                    ts = parse_ts(m.group("ts"))
                except ValueError:
                    continue
                out.append({"ts": ts, "script": m.group("script"), "action": m.group("action"),
                            "msg": m.group("msg")})
    out.sort(key=lambda r: r["ts"])
    return out


def load_measures(specs: list[str]) -> dict:
    """Gộp nhiều file measure.py. "file.json:after_h6" đổi tên trạng thái để không gộp với lượt khác."""
    measure: dict = {"data": {}}
    for spec_path in specs:
        path, label = spec_path, None
        head, sep, tail = spec_path.rpartition(":")
        if sep and head and tail and not any(c in tail for c in "/\\."):
            path, label = head, tail
        with open(path, encoding="utf-8") as fh:
            m = json.load(fh)
        for kb, states in (m.get("data") or {}).items():
            for state, block in states.items():
                name = label or state
                measure["data"].setdefault(kb, {}).setdefault(name, {"runs": []})
                measure["data"][kb][name]["runs"].extend(block.get("runs", []))
    return measure


# --- Tính toán ---

def _first(items: list[dict], start: datetime, end: datetime, pred) -> dict | None:
    for it in items:
        if it["ts"] < start:
            continue
        if it["ts"] > end:
            return None
        if pred(it):
            return it
    return None


def summarize(values: list[float | None]) -> dict | None:
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return {"n": len(vals), "median": round(statistics.median(vals), 2),
            "min": round(min(vals), 2), "max": round(max(vals), 2)}


def _secs(a: datetime | None, b: datetime | None) -> float | None:
    if a is None or b is None:
        return None
    return round((b - a).total_seconds(), 3)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat().replace("+00:00", "Z") if dt else None


def collect_runs(measure: dict) -> list[dict]:
    """Phẳng hóa file measure.py thành [{kb, state, run, start, end}] sắp theo lúc bắt đầu."""
    runs = []
    for kb, states in (measure.get("data") or {}).items():
        for state, block in states.items():
            for r in block.get("runs", []):
                start = parse_ts(r["started_utc"])
                end = start + timedelta(seconds=float(r.get("duration_s") or 0))
                runs.append({"kb": kb, "state": state, "run": r.get("run"), "start": start, "end": end})
    runs.sort(key=lambda r: r["start"])
    return runs


def _floor_s(dt: datetime) -> datetime:
    return dt.replace(microsecond=0)


def evaluate_run(run: dict, next_start: datetime | None, nginx: list[dict], alerts: list[dict],
                 ar: list[dict], exclude_ips: set[str], window_s: float = DETECT_WINDOW_S) -> dict:
    """Một lượt đo -> mốc cảnh báo / phản ứng.

    Độ phân giải: nginx.json và active-responses.log chỉ ghi tới GIÂY, còn started_utc của measure.py và
    alerts.json ghi tới mili giây. Vì vậy:
      - t0 = started_utc (mili giây, lúc script tấn công bắt đầu, ngay trước request đầu); nginx.json chỉ dùng
        để xác nhận có request của lượt đó trong log (tìm từ giây chứa t0, không lấy request của lượt trước).
      - cảnh báo thuộc lượt nếu SỰ KIỆN gây ra nó (data.timestamp trong alerts.json) nằm trong
        [giây chứa t0, lúc lượt kế tiếp bắt đầu) và cảnh báo đến trong t0 + 300 s. Wazuh có thể ra cảnh báo chậm
        1–2 s, nên với các lượt cách nhau ~2 s (KB4) không được gán theo mốc cảnh báo. Cảnh báo không có
        data.timestamp thì gán theo mốc cảnh báo như cũ.
      - phản ứng tìm từ giây chứa cảnh báo; không có cảnh báo thì từ giây sau t0 (tránh dòng của lượt trước
        rơi cùng giây). cảnh báo->phản ứng tính theo giây chẵn (0 = cùng giây).
    """
    spec = KB_RULES.get(run["kb"], {"rules": set(), "actions": set()})
    t0 = run["start"]
    end = t0 + timedelta(seconds=window_s)
    if next_start is not None and next_start > t0:
        end = min(end, next_start)
    first_req = _first(nginx, _floor_s(t0), max(run["end"], _floor_s(t0) + timedelta(seconds=1)),
                       lambda r: r["src_ip"] not in exclude_ips)

    # nginx.json chỉ ghi tới giây nên mốc sự kiện có thể sớm hơn t0 tối đa 1 s.
    ev_from = _floor_s(t0)
    ev_to = next_start if (next_start is not None and next_start > t0) else t0 + timedelta(seconds=window_s)

    def _mine(a: dict) -> bool:
        if a["rule_id"] not in spec["rules"]:
            return False
        if a.get("event_ts") is not None:
            return ev_from <= a["event_ts"] < ev_to
        return t0 <= a["ts"] < end

    alert = _first(alerts, ev_from, t0 + timedelta(seconds=window_s), _mine)
    if alert:
        resp_from = _floor_s(alert["ts"])
    else:
        resp_from = _floor_s(t0) + timedelta(seconds=1)
    resp_end = end
    if alert and alert["ts"] >= end:  # cảnh báo đến muộn, sau khi lượt kế tiếp đã bắt đầu
        resp_end = _floor_s(alert["ts"]) + timedelta(seconds=2)
    resp = _first(ar, resp_from, resp_end, lambda x: x["action"] in spec["actions"])
    return {
        "kb": run["kb"], "state": run["state"], "run": run["run"],
        "t0": _iso(t0), "nginx_first_req": _iso(first_req["ts"]) if first_req else None,
        "alert_ts": _iso(alert["ts"]) if alert else None,
        "alert_rule": alert["rule_id"] if alert else None,
        "response_ts": _iso(resp["ts"]) if resp else None,
        "response_action": resp["action"] if resp else None,
        "detected": alert is not None,
        "t0_to_alert_s": _secs(t0, alert["ts"]) if alert else None,
        "t0_to_response_s": _secs(t0, resp["ts"]) if resp else None,
        "alert_to_response_s": _secs(_floor_s(alert["ts"]), resp["ts"]) if alert and resp else None,
    }


def timing(measure: dict, nginx: list[dict], alerts: list[dict], ar: list[dict],
           exclude_ips: set[str], window_s: float = DETECT_WINDOW_S) -> dict:
    runs = collect_runs(measure)
    rows = []
    for i, run in enumerate(runs):
        nxt = runs[i + 1]["start"] if i + 1 < len(runs) else None
        rows.append(evaluate_run(run, nxt, nginx, alerts, ar, exclude_ips, window_s))
    summary: dict = {}
    for row in rows:
        summary.setdefault(row["kb"], {}).setdefault(row["state"], []).append(row)
    out = {}
    for kb, states in summary.items():
        out[kb] = {}
        for state, rs in states.items():
            out[kb][state] = {
                "runs": len(rs),
                "detected": sum(r["detected"] for r in rs),
                "detection_rate": round(sum(r["detected"] for r in rs) / len(rs), 3) if rs else None,
                "t0_to_alert_s": summarize([r["t0_to_alert_s"] for r in rs]),
                "t0_to_response_s": summarize([r["t0_to_response_s"] for r in rs]),
                "alert_to_response_s": summarize([r["alert_to_response_s"] for r in rs]),
            }
    return {"window_s": window_s, "min_level": ALERT_MIN_LEVEL, "summary": out, "runs": rows}


def false_positives(since: datetime, until: datetime, client_ips: set[str], nginx: list[dict],
                    alerts: list[dict], ar: list[dict]) -> dict:
    in_win = lambda r: since <= r["ts"] <= until  # noqa: E731
    reqs = [r for r in nginx if in_win(r) and (not client_ips or r["src_ip"] in client_ips)]
    al = [a for a in alerts if in_win(a)]
    acts = [x for x in ar if in_win(x) and x["action"] in {"ADD", "REVOKE", "LOCK"}]
    by_rule: dict[str, int] = {}
    for a in al:
        by_rule[a["rule_id"]] = by_rule.get(a["rule_id"], 0) + 1
    by_action: dict[str, int] = {}
    for x in acts:
        by_action[x["action"]] = by_action.get(x["action"], 0) + 1
    total = len(reqs)
    blocked = sum(1 for r in reqs if r["status"] == 403)
    limited = sum(1 for r in reqs if r["status"] == 429)
    return {
        "since": _iso(since), "until": _iso(until), "client_ips": sorted(client_ips),
        "requests": total,
        "blocked_403": blocked, "rate_limited_429": limited,
        "blocked_pct": round(100 * blocked / total, 3) if total else None,
        "alerts_level_ge_10": len(al), "alerts_by_rule": dict(sorted(by_rule.items())),
        "ar_actions": len(acts), "ar_by_action": dict(sorted(by_action.items())),
        "ar_lines": [f"{_iso(x['ts'])} {x['script']}: {x['action']}: {x['msg']}" for x in acts],
    }


# --- In bảng ---

def _fmt(s: dict | None) -> str:
    return "—" if not s else f"{s['median']} ({s['min']}–{s['max']})"


def print_timing(res: dict) -> None:
    print(f"Phát hiện = cảnh báo mức >= {res['min_level']} trong {int(res['window_s'])} s kể từ request đầu.")
    print("Thời gian ghi trung vị (min–max), đơn vị giây.\n")
    hdr = f"{'KB':<6}{'State':<8}{'Phát hiện':>11}  {'t0→cảnh báo':<20}{'t0→phản ứng':<20}{'cảnh báo→phản ứng':<20}"
    print(hdr)
    print("-" * len(hdr))
    for kb, states in res["summary"].items():
        for state, s in states.items():
            print(f"{kb:<6}{state:<8}{s['detected']:>5}/{s['runs']:<5}  {_fmt(s['t0_to_alert_s']):<20}"
                  f"{_fmt(s['t0_to_response_s']):<20}{_fmt(s['alert_to_response_s']):<20}")
    print("\nt0 = lúc lượt bắt đầu (measure.py, mili giây). Phản ứng ghi theo giây: cảnh báo→phản ứng = 0 nghĩa là cùng giây.")
    no_nginx = sum(1 for r in res["runs"] if r["nginx_first_req"] is None)
    if no_nginx:
        print(f"[!] {no_nginx} lượt không thấy request nào trong nginx.json: kiểm lại file nginx có đủ khoảng giờ đo không.")


def print_fp(res: dict) -> None:
    print(f"Khoảng {res['since']} → {res['until']}, IP hợp lệ: {', '.join(res['client_ips']) or '(mọi IP)'}")
    print(f"  Request: {res['requests']}   bị 403: {res['blocked_403']} ({res['blocked_pct']}%)   "
          f"bị 429: {res['rate_limited_429']}")
    print(f"  Cảnh báo mức >= 10 (báo nhầm): {res['alerts_level_ge_10']} {res['alerts_by_rule'] or ''}")
    print(f"  Active response chạy nhầm: {res['ar_actions']} {res['ar_by_action'] or ''}")
    for line in res["ar_lines"]:
        print(f"    {line}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Tỷ lệ phát hiện, thời gian cảnh báo/phản ứng, false positive.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--nginx", nargs="+", default=[], help="nginx.json (Web Server)")
        sp.add_argument("--alerts", nargs="+", required=True, help="alerts.json hoặc .json.gz (Wazuh Server)")
        sp.add_argument("--ar", nargs="+", default=[], help="active-responses.log (Web Server)")
        sp.add_argument("--out", default=None, help="ghi kết quả JSON")

    t = sub.add_parser("timing", help="tỷ lệ phát hiện + thời gian cho các lượt của measure.py")
    t.add_argument("--measure", nargs="+", required=True,
                   help="file JSON do attacks/measure.py ghi; thêm ':nhan' để đặt tên trạng thái riêng "
                        "(vd measure_after_h6.json:after_h6)")
    t.add_argument("--exclude-ip", nargs="*", default=["192.168.50.20", "127.0.0.1"],
                   help="IP không tính là kẻ tấn công khi tìm request đầu (mặc định: Client, localhost)")
    t.add_argument("--window", type=float, default=DETECT_WINDOW_S)
    common(t)

    f = sub.add_parser("fp", help="false positive trong một khoảng chỉ có traffic hợp lệ")
    f.add_argument("--since", required=True, help="mốc đầu, ISO 8601 (vd 2026-12-01T03:00:00Z)")
    f.add_argument("--until", required=True, help="mốc cuối")
    f.add_argument("--client-ip", nargs="*", default=["192.168.50.20"], help="IP chạy Locust")
    common(f)

    a = p.parse_args(argv)
    nginx = load_nginx(a.nginx)
    alerts = load_alerts(a.alerts)
    ar = load_ar(a.ar)
    print(f"Đã nạp: {len(nginx)} dòng nginx, {len(alerts)} cảnh báo mức >= {ALERT_MIN_LEVEL}, "
          f"{len(ar)} dòng active response.\n")

    if a.cmd == "timing":
        measure = load_measures(a.measure)
        res = timing(measure, nginx, alerts, ar, set(a.exclude_ip), a.window)
        print_timing(res)
    else:
        res = false_positives(parse_ts(a.since), parse_ts(a.until), set(a.client_ip), nginx, alerts, ar)
        print_fp(res)

    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=2)
        print(f"\nĐã ghi: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
