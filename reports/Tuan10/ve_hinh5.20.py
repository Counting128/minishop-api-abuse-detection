"""Hình 5.20: tỷ lệ phát hiện Before/After (số liệu reports/Tuan8/KetQua_BeforeAfter.md, bảng 10 lượt).

Vẽ lại để chú giải không đè nhãn 10/10 của cột KB1 (chú giải đặt phía trên vùng vẽ).
"""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

kb = ["KB1", "KB2", "KB3b", "KB4"]
before, after = [0, 0, 0, 9], [10, 10, 10, 10]
fig, ax = plt.subplots(figsize=(11.6, 5.6), dpi=100)
x = range(len(kb)); w = 0.36
b1 = ax.bar([i - w / 2 for i in x], before, w, color="#9aaabb", label="Before")
b2 = ax.bar([i + w / 2 for i in x], after, w, color="#1f3a60", label="After")
for bars, vals in ((b1, before), (b2, after)):
    for r, v in zip(bars, vals):
        ax.text(r.get_x() + r.get_width() / 2, v + 0.15, f"{v}/10", ha="center", va="bottom", fontsize=12)
ax.set_xticks(list(x)); ax.set_xticklabels(kb, fontsize=13)
ax.set_ylim(0, 11.5); ax.set_ylabel("Số lượt phát hiện / 10", fontsize=13)
ax.tick_params(axis="y", labelsize=12)
ax.spines[["top", "right"]].set_visible(False)
ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False, fontsize=13)
fig.tight_layout()
fig.savefig(sys.argv[1] if len(sys.argv) > 1 else "Hinh5.20_ty_le_phat_hien.png", dpi=100, facecolor="white")
