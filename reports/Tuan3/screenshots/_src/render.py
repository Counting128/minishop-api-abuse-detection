"""Render các sơ đồ *.html trong thư mục này thành PNG 16:9 ở thư mục cha (reports/screenshots/Tuan3).

Cần Google Chrome (headless).
    python render.py            # render tất cả
    python render.py 01 03      # chỉ các file bắt đầu bằng 01, 03
"""

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT_DIR = HERE.parent
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
WIDTH, HEIGHT = 1600, 900  # khớp <svg width height> trong các file html
SCALE = 2  # PNG 3200 × 1800, sắc nét khi chèn vào slide/Word


def render(html: Path) -> Path:
    out = OUT_DIR / f"{html.stem}.png"
    subprocess.run(
        [
            str(CHROME),
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            f"--force-device-scale-factor={SCALE}",
            f"--window-size={WIDTH},{HEIGHT}",
            f"--screenshot={out}",
            "--virtual-time-budget=2000",
            html.as_uri(),
        ],
        check=True,
        capture_output=True,
    )
    return out


def main(prefixes: list[str]) -> None:
    for html in sorted(HERE.glob("*.html")):
        if prefixes and not any(html.name.startswith(p) for p in prefixes):
            continue
        print(f"{html.name} -> {render(html).name}")


if __name__ == "__main__":
    main(sys.argv[1:])
