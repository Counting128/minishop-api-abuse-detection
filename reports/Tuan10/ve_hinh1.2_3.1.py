"""Vẽ lại Hình 1.2 (chuỗi tấn công) và Hình 3.1 (kiến trúc + 3 điểm đặt control), cùng kiểu hình cũ.

Tuần 10: KB3a đổi sang mã độc trong trang (SDK quảng cáo) trộm token; active response chỉ còn gọi /internal/lock.
Cách chạy: python ve_hinh1.2_3.1.py <thư mục ra>
"""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

NAVY, NAVY_F = "#1f3a68", "#e8eef8"
RED, RED_F = "#c62828", "#fdecea"
NOTE, NOTE_F = "#e0a030", "#fff6dd"
GREEN, GREEN_F = "#2e7d32", "#e8f5e9"
GRAY, GRAY_F = "#777777", "#f2f2f2"
OUT = sys.argv[1] if len(sys.argv) > 1 else "."


def canvas(w, h):
    fig = plt.figure(figsize=(w / 100, h / 100), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w); ax.set_ylim(h, 0); ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, edge, face, fs=15, color="black", weight="normal"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=8", ec=edge, fc=face, lw=2.2))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=color,
            fontweight=weight, linespacing=1.45)


def arrow(ax, p, q, color=NAVY, ls="-", lw=2.2):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=18, color=color, lw=lw,
                                 linestyle=ls, shrinkA=2, shrinkB=2))


# ── Hình 1.2 ──
fig, ax = canvas(1615, 510)
ax.text(807, 52, "Chuỗi tấn công điển hình nhắm vào API và token", ha="center", va="center",
        fontsize=19, fontweight="bold")
steps = [("Thu thập\ncredential bị lộ\n(combo list)", RED),
         ("Credential\nstuffing qua\nnhiều IP", RED),
         ("Đăng nhập\nthành công,\nnhận token", NOTE),
         ("Dò đối tượng\n(BOLA) / nâng\nquyền (API3)", NOTE),
         ("Token bị trộm\n(mã độc trong\ntrang) → phát lại", NOTE),
         ("Lộ dữ liệu,\nchiếm tài khoản\nkhông ai biết", NAVY)]
x0, bw, gap = 34, 229, 32
for i, (t, c) in enumerate(steps):
    x = x0 + i * (bw + gap)
    box(ax, x, 158, bw, 241, t, c, NAVY_F, fs=15)
    if i:
        arrow(ax, (x - gap, 278), (x - 1, 278))
ax.text(807, 447, 'Mỗi bước đều dùng request "trông hợp lệ" nên khó bị chặn bởi giới hạn tốc độ theo IP',
        ha="center", va="center", fontsize=15, style="italic", color="#444444")
fig.savefig(f"{OUT}/Hinh1.2_chuoi_tan_cong.png", dpi=100, facecolor="white")
plt.close(fig)

# ── Hình 3.1 ──
fig, ax = canvas(1615, 850)
ax.text(807, 46, "Ba điểm đặt control: cổng vào (Nginx) – ứng dụng (FastAPI) – giám sát (Wazuh)", ha="center",
        va="center", fontsize=19, fontweight="bold")
box(ax, 40, 328, 230, 162, "Client\n(trình duyệt,\nLocust, Kali)", GRAY, GRAY_F, fs=16)
box(ax, 357, 275, 322, 268, "Nginx (:443)\n\n• TLS\n• limit_req 50r/s\n• chặn IP (geo map)\n• ghi đè X-Forwarded-For",
    NAVY, NAVY_F, fs=15)
ax.add_patch(FancyBboxPatch((764, 196), 430, 426, boxstyle="round,pad=0,rounding_size=8", ec=NAVY, fc=NAVY, lw=2.2))
ax.text(979, 409, "FastAPI (:8000)\n\n• xác thực JWT ES256 + DPoP\n• xoay vòng refresh token\n• kiểm quyền chức năng,\n"
        "  đối tượng, thuộc tính\n• module hành vi (Redis)\n• chặn đăng nhập khi bị khóa (423)\n• ghi log JSON",
        ha="center", va="center", fontsize=15, color="white", linespacing=1.45)
box(ax, 1279, 236, 296, 136, "PostgreSQL", GREEN, GREEN_F, fs=16)
box(ax, 1279, 432, 296, 136, "Redis\n(token, bộ đếm, cờ khóa)", RED, RED_F, fs=16)
box(ax, 541, 688, 612, 136, "Wazuh Server: decoder → luật tương quan → cảnh báo", NOTE, NOTE_F, fs=15)
box(ax, 1239, 688, 348, 136, "Active response\n(block_ip.sh, revoke_session.sh)", NOTE, NOTE_F, fs=13.5)
arrow(ax, (270, 409), (355, 409)); ax.text(313, 382, "HTTPS", ha="center", fontsize=14, color=NAVY)
arrow(ax, (679, 409), (762, 409))
arrow(ax, (1194, 304), (1277, 304)); arrow(ax, (1194, 500), (1277, 500))
arrow(ax, (520, 543), (645, 686), color="#555555", ls="--")
ax.text(485, 604, "nginx.json", ha="center", va="center", fontsize=14, color="#555555")
arrow(ax, (937, 622), (890, 686), color="#555555", ls="--")
ax.text(992, 643, "app.json", ha="center", va="center", fontsize=14, color="#555555")
arrow(ax, (1153, 756), (1237, 756))
arrow(ax, (1410, 688), (1210, 620), color=RED, ls="--")
ax.text(1345, 650, "/internal/lock", ha="center", va="center", fontsize=14, color=RED,
        bbox=dict(fc="white", ec="none", pad=1))
fig.savefig(f"{OUT}/Hinh3.1_kien_truc_3_diem_control.png", dpi=100, facecolor="white")
print("saved")
