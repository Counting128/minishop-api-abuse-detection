"""Hình 4.18: ảnh code revoke_session.sh (đọc trực tiếp từ deploy/wazuh/revoke_session.sh, không gõ tay).

Cách chạy: python ve_hinh4.18.py <revoke_session.sh> <dòng đầu> <dòng cuối> <ảnh ra>
"""
import sys
from PIL import Image, ImageDraw, ImageFont

src, a, b, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
lines = open(src, encoding="utf-8").read().splitlines()[a - 1:b]
font = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 22)
lh, pad, gutter = 23, 10, 70
cw = font.getlength("M")
width = int(gutter + cw * max(len(l.expandtabs(4)) for l in lines) + 2 * pad)
img = Image.new("RGB", (width, lh * len(lines) + 2 * pad), "white")
d = ImageDraw.Draw(img)
for i, line in enumerate(lines):
    y = pad + i * lh
    d.text((pad + gutter - 18, y), str(a + i), font=font, fill="black", anchor="ra")
    d.text((pad + gutter, y), line.expandtabs(4), font=font, fill="black")
img.save(out)
print("saved", out, img.size)
