"""Vẽ lại Hình 2.6: trộm token qua quảng cáo độc hại + DPoP (cùng kiểu với các hình cũ)."""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

NAVY, NAVY_F = "#1f3a68", "#e8eef8"
RED, RED_F = "#c62828", "#fdecea"
GRAY, GRAY_F = "#777777", "#f2f2f2"
GREEN, GREEN_F = "#2e7d32", "#e8f5e9"
NOTE, NOTE_F = "#e0a030", "#fff6dd"

fig = plt.figure(figsize=(16.15, 7.4), dpi=100)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, 1615); ax.set_ylim(740, 0); ax.axis("off")


def box(x, y, w, h, text, edge, face, fs=15, weight="normal", lw=2.2):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=8",
                                ec=edge, fc=face, lw=lw))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight=weight, linespacing=1.45)


def arrow(p, q, color, label=None, lx=None, ly=None, rad=0.0, fs=13.5):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=18, color=color, lw=2.2,
                                 connectionstyle=f"arc3,rad={rad}", shrinkA=2, shrinkB=2))
    if label:
        ax.text(lx, ly, label, ha="center", va="center", fontsize=fs, color=color,
                bbox=dict(fc="white", ec="none", pad=1.5))


ax.text(807, 32, "Trộm access token qua quảng cáo độc hại và vai trò của DPoP", ha="center",
        va="center", fontsize=19, fontweight="bold")

# Trình duyệt nạn nhân: khung ngoài + 2 thành phần bên trong
ax.add_patch(FancyBboxPatch((30, 85), 470, 560, boxstyle="round,pad=0,rounding_size=10",
                            ec=GRAY, fc=GRAY_F, lw=2.2))
ax.text(265, 115, "Trình duyệt nạn nhân (đã đăng nhập)", ha="center", va="center", fontsize=15,
        fontweight="bold")
box(60, 150, 410, 150, "SPA Mini Shop\naccess token chỉ nằm trong bộ nhớ\n(After: khóa DPoP extractable=false)",
    NAVY, NAVY_F, fs=14)
box(60, 430, 410, 150, "SDK quảng cáo độc hại\n(nhúng sẵn trong SPA)\nbật pop-up \"GIẢM 50%\"", RED, RED_F, fs=14)
arrow((265, 300), (265, 430), RED, "1. hook fetch, đọc\nheader Authorization", 265, 365, fs=13)

# API shop
box(1080, 110, 500, 170, "API Mini Shop\n/api/me", NAVY, NAVY_F, fs=16)
arrow((470, 205), (1080, 195), NAVY, "Authorization: Bearer|DPoP <token>  (+ proof ở After)", 775, 172)

# Máy thu thập của kẻ tấn công
box(1080, 455, 500, 150, "Máy thu thập của kẻ tấn công\n192.168.50.10:8443\n(kb3a_collector.py)", RED, RED_F, fs=14)
arrow((470, 520), (1080, 530), RED, "2. bấm × → mở tab mới\nGET /uu-dai?t=<access token>", 775, 575)

# Phát lại
arrow((1330, 455), (1330, 280), RED, "3. phát lại\nGET /api/me", 1330, 368)

# Kết quả Before / After
box(560, 300, 330, 60, "Before (Bearer): 200, lộ hồ sơ", RED, "white", fs=13.5, lw=1.8)
box(560, 375, 330, 80, "After (DPoP): 401, kẻ tấn công\nkhông có khóa để ký proof", GREEN, GREEN_F, fs=13.5, lw=1.8)
ax.add_patch(FancyArrowPatch((1260, 285), (892, 330), arrowstyle="-", color=GRAY, lw=1.2,
                             linestyle=(0, (4, 3))))
ax.add_patch(FancyArrowPatch((1260, 285), (892, 415), arrowstyle="-", color=GRAY, lw=1.2,
                             linestyle=(0, (4, 3))))

box(560, 650, 1020, 46, "After: lần phát lại bị 401 ghi sự kiện access_key_mismatch → Wazuh cảnh báo 100232",
    NOTE, NOTE_F, fs=13.5, lw=1.8)

fig.savefig(sys.argv[1], dpi=100, bbox_inches="tight", pad_inches=0.15, facecolor="white")
