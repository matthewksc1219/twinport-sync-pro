# -*- coding: utf-8 -*-
"""生成圖示：SVG + 多尺寸 PNG（純標準庫，唔使 Pillow）。設計：深海綠圓角底、雙向箭嘴。"""
import struct, sys, zlib
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
from pathlib import Path

SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<rect x="16" y="16" width="480" height="480" rx="110" fill="#0e4f45"/>
<rect x="96" y="150" width="320" height="64" rx="32" fill="#f2a541"/>
<path d="M360 110 L448 182 L360 254 Z" fill="#f2a541"/>
<rect x="96" y="298" width="320" height="64" rx="32" fill="#ffffff"/>
<path d="M152 258 L64 330 L152 402 Z" fill="#ffffff"/>
</svg>
"""

def _png(size):
    # 簡單像素繪圖：圓角底 + 兩條箭嘴
    rows = []
    def inside_rounded(x, y):
        r = size * 0.22; m = size * 0.03
        if x < m or y < m or x > size - m or y > size - m:
            return False
        for cx, cy in [(m + r, m + r), (size - m - r, m + r), (m + r, size - m - r), (size - m - r, size - m - r)]:
            in_corner_x = x < m + r if cx < size / 2 else x > size - m - r
            in_corner_y = y < m + r if cy < size / 2 else y > size - m - r
            if in_corner_x and in_corner_y and (x - cx) ** 2 + (y - cy) ** 2 > r ** 2:
                return False
        return True
    for y in range(size):
        row = bytearray()
        for x in range(size):
            u, v = x / size, y / size
            if not inside_rounded(x, y):
                row += bytes((0, 0, 0, 0)); continue
            color = (14, 79, 69, 255)
            # 上箭嘴（橙，向右）
            if 0.29 < v < 0.42 and 0.19 < u < 0.70:
                color = (242, 165, 65, 255)
            if 0.70 <= u < 0.88 and abs(v - 0.355) < (0.88 - u) * 0.75:
                color = (242, 165, 65, 255)
            # 下箭嘴（白，向左）
            if 0.58 < v < 0.71 and 0.30 < u < 0.81:
                color = (255, 255, 255, 255)
            if 0.12 < u <= 0.30 and abs(v - 0.645) < (u - 0.12) * 0.75:
                color = (255, 255, 255, 255)
            row += bytes(color)
        rows.append(b"\x00" + bytes(row))
    raw = b"".join(rows)
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")

def main(out_dir=None):
    out = Path(out_dir or Path(__file__).resolve().parent.parent / "assets")
    out.mkdir(parents=True, exist_ok=True)
    (out / "icon.svg").write_text(SVG, encoding="utf-8")
    for size in (16, 32, 48, 64, 128, 192, 256, 512):
        (out / f"icon-{size}.png").write_bytes(_png(size))
    (out / "icon.png").write_bytes(_png(256))
    print(f"圖示已生成：{out}")

if __name__ == "__main__":
    main()
