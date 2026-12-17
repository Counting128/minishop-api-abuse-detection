"""Vẽ lại Hình 3.7: chuỗi phát hiện và phản ứng (tuần 9: lock thay revoke, 423, admin mở khóa).

Nguồn: deploy/wazuh/ar-config.xml (5 khối active-response), deploy/wazuh/revoke_session.sh.
"""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

NAVY, NAVY_F = "#1f3a68", "#e8eef8"
RED = "#c62828"
GREEN = "#2e7d32"
NOTE, NOTE_F = "#e0a030", "#fff6dd"
GRAY = "#999999"

W, H = 1615, 1080
fig = plt.figure(figsize=(W / 100, H / 100), dpi=100)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, W); ax.set_ylim(H, 0); ax.axis("off")

ax.text(W / 2, 45, "Chuỗi phát hiện và phản ứng: từ request tới active response", ha="center",
        va="center", fontsize=19, fontweight="bold")

X = [175, 597, 1018, 1440]
for x, name in zip(X, ["Kali", "Nginx / API", "Wazuh", "Active response"]):
    ax.add_patch(FancyBboxPatch((x - 128, 67), 256, 83, boxstyle="round,pad=0,rounding_size=8",
                                ec=NAVY, fc=NAVY_F, lw=2.2))
    ax.text(x, 108, name, ha="center", va="center", fontsize=15, fontweight="bold")
    ax.plot([x, x], [150, H - 40], ls=(0, (1, 2)), color=GRAY, lw=1.5)


def msg(a, b, y, text, color=NAVY, dy=20):
    ax.add_patch(FancyArrowPatch((X[a], y), (X[b], y), arrowstyle="-|>", mutation_scale=16,
                                 color=color, lw=2.2, shrinkA=3, shrinkB=6))
    ax.text((X[a] + X[b]) / 2, y - dy, text, ha="center", va="center", fontsize=13.5, color=color,
            linespacing=1.45, bbox=dict(fc="white", ec="none", pad=0.5))


def note(x, y, text):
    ax.text(x, y, text, ha="center", va="center", fontsize=13.5, color="#333333", linespacing=1.5,
            bbox=dict(boxstyle="round,pad=0.35", fc=NOTE_F, ec=NOTE, lw=1.5))


msg(0, 1, 205, "request tấn công (t0)")
note(807, 270, "API ghi log JSON: request / auth / behavior / audit vào /var/log/minishop")
msg(1, 2, 345, "Wazuh agent đọc app.json, nginx.json")
note(807, 410, "decoder JSON → luật nền 1001xx → luật tương quan 1002xx (mức ≥ 10)")
msg(2, 3, 490, "khớp <rules_id> (5 khối active-response)")
msg(3, 1, 565, "block_ip.sh (100210, 100241): ghi blocklist.map + nginx -s reload", RED)
msg(3, 1, 645, "revoke_session.sh (100212, 100220, 100261): POST 127.0.0.1:8081/internal/lock", RED)
note(1018, 715, "lock = đặt cờ khóa trong Redis + thu hồi mọi token hiện có của tài khoản")
msg(1, 0, 835, "403 (IP bị chặn)\n401 (token bị thu hồi)\n423 (đăng nhập lại khi bị khóa)", RED, dy=50)

ax.text(807, 900, "Thời hạn khóa", ha="center", va="center", fontsize=14, fontweight="bold")
note(807, 962, "100220 (BOLA, theo ngưỡng): khóa 900 giây rồi tự mở\n"
               "100212 (tài khoản bị chiếm), 100261 (leo quyền): khóa đến khi admin bấm Mở khóa "
               "ở trang Quản lý người dùng (luật 100270 ghi lại)")

out = sys.argv[1] if len(sys.argv) > 1 else "Hinh3.7_chuoi_phat_hien_phan_ung.png"
fig.savefig(out, dpi=100, facecolor="white")
print("saved", out)
