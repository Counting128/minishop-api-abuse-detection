#!/usr/bin/env python3
"""So độ trễ p95 Before/After từ CSV của Locust (tuần 8, đề cương MT5 + mục 7: "độ trễ p95 tăng thêm khi bật module").

Locust chạy với --csv <tiền tố> ghi <tiền tố>_stats.csv: mỗi dòng một endpoint (Type, Name, ..., "95%", ...) và
dòng cuối "Aggregated". Mỗi trạng thái chạy vài lượt (cùng tham số -u/-r/-t), truyền hết các file vào:

    python3 locust/compare_p95.py \
        --before results/before_1_stats.csv results/before_2_stats.csv results/before_3_stats.csv \
        --after  results/after_1_stats.csv  results/after_2_stats.csv  results/after_3_stats.csv \
        --out reports/Tuan8/p95.json

Với mỗi endpoint: p95 mỗi lượt → trung vị (min–max) qua các lượt, rồi chênh lệch After − Before (ms và %).
Thêm cột tỷ lệ lỗi (Failure Count / Request Count) để thấy control có làm request hợp lệ lỗi hay không.
Chỉ dùng thư viện chuẩn.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys


def read_stats(path: str) -> dict[str, dict]:
    """{endpoint: {p95, requests, failures}} từ một file *_stats.csv."""
    out = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            name = row.get("Name") or ""
            typ = row.get("Type") or ""
            key = "Aggregated" if name == "Aggregated" else f"{typ} {name}".strip()
            try:
                p95 = float(row["95%"])
                req = int(float(row["Request Count"]))
                fail = int(float(row["Failure Count"]))
            except (KeyError, TypeError, ValueError):
                continue  # dòng N/A (endpoint không có request)
            if req == 0:
                continue
            out[key] = {"p95": p95, "requests": req, "failures": fail}
    return out


def _sum(vals: list[float]) -> dict:
    return {"n": len(vals), "median": round(statistics.median(vals), 1),
            "min": round(min(vals), 1), "max": round(max(vals), 1)}


def aggregate(paths: list[str]) -> dict[str, dict]:
    per: dict[str, dict] = {}
    for path in paths:
        for key, s in read_stats(path).items():
            d = per.setdefault(key, {"p95": [], "requests": 0, "failures": 0})
            d["p95"].append(s["p95"])
            d["requests"] += s["requests"]
            d["failures"] += s["failures"]
    return {k: {"p95": _sum(v["p95"]), "requests": v["requests"], "failures": v["failures"],
                "fail_pct": round(100 * v["failures"] / v["requests"], 2) if v["requests"] else None}
            for k, v in per.items()}


def compare(before: dict, after: dict) -> list[dict]:
    rows = []
    keys = sorted(set(before) | set(after), key=lambda k: (k == "Aggregated", k))
    for k in keys:
        b, a = before.get(k), after.get(k)
        row = {"endpoint": k, "before": b, "after": a, "delta_ms": None, "delta_pct": None}
        if b and a:
            bm, am = b["p95"]["median"], a["p95"]["median"]
            row["delta_ms"] = round(am - bm, 1)
            row["delta_pct"] = round(100 * (am - bm) / bm, 1) if bm else None
        rows.append(row)
    return rows


def _cell(s: dict | None) -> str:
    if not s:
        return "—"
    p = s["p95"]
    return f"{p['median']:g} ({p['min']:g}–{p['max']:g})"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="So p95 Before/After từ CSV Locust.")
    p.add_argument("--before", nargs="+", required=True, help="các file *_stats.csv ở Before")
    p.add_argument("--after", nargs="+", required=True, help="các file *_stats.csv ở After")
    p.add_argument("--out", default=None, help="ghi kết quả JSON")
    a = p.parse_args(argv)

    rows = compare(aggregate(a.before), aggregate(a.after))
    print(f"p95 (ms), trung vị (min–max) qua {len(a.before)} lượt Before / {len(a.after)} lượt After\n")
    hdr = f"{'Endpoint':<34}{'Before':<22}{'After':<22}{'Chênh':>10}{'%':>8}{'Lỗi B/A %':>14}"
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        d = "—" if r["delta_ms"] is None else f"{r['delta_ms']:+g}"
        pct = "—" if r["delta_pct"] is None else f"{r['delta_pct']:+g}"
        fb = "—" if not r["before"] else f"{r['before']['fail_pct']:g}"
        fa = "—" if not r["after"] else f"{r['after']['fail_pct']:g}"
        print(f"{r['endpoint'][:33]:<34}{_cell(r['before']):<22}{_cell(r['after']):<22}{d:>10}{pct:>8}{fb + '/' + fa:>14}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"before_files": a.before, "after_files": a.after, "rows": rows}, f,
                      ensure_ascii=False, indent=2)
        print(f"\nĐã ghi: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
