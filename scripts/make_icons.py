"""Generate Aria's PWA icons.

Android's install prompt wants real 192x192 and 512x512 PNGs, so they have to
exist as files. Rather than commit opaque binaries nobody can edit, they are
generated here: the shape is code, so it can be changed and re-run.

Writes PNG bytes directly (zlib + struct). No image library needed.

    python scripts/make_icons.py
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "aria" / "web" / "static"

# Matches the palette in styles.css.
BACKGROUND = (0x0E, 0x11, 0x16)
ACCENT_TOP = (0x7C, 0x9C, 0xFF)
ACCENT_BOTTOM = (0xB4, 0x9C, 0xFF)

# The "A": apex, two feet, and a crossbar. Normalised 0..1 coordinates, kept
# inside the middle 80% so a maskable icon can crop to a circle safely.
APEX = (0.50, 0.21)
LEFT_FOOT = (0.25, 0.79)
RIGHT_FOOT = (0.75, 0.79)
STROKE = 0.095
BAR_TOP, BAR_BOTTOM = 0.595, 0.675
CORNER_RADIUS = 0.22  # of the full width


def _distance_to_segment(px, py, ax, ay, bx, by) -> float:
    """Shortest distance from a point to a line segment."""
    dx, dy = bx - ax, by - ay
    length_squared = dx * dx + dy * dy
    if length_squared == 0:
        return ((px - ax) ** 2 + (py - ay) ** 2) ** 0.5
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length_squared))
    nearest_x, nearest_y = ax + t * dx, ay + t * dy
    return ((px - nearest_x) ** 2 + (py - nearest_y) ** 2) ** 0.5


def _inside_rounded_square(x: float, y: float, radius: float) -> bool:
    """Is (x, y) inside a rounded square spanning 0..1?"""
    cx = min(max(x, radius), 1.0 - radius)
    cy = min(max(y, radius), 1.0 - radius)
    dx, dy = x - cx, y - cy
    if dx == 0 and dy == 0:
        return True
    return (dx * dx + dy * dy) ** 0.5 <= radius


def _glyph_coverage(x: float, y: float) -> bool:
    """Is (x, y) part of the letter A?"""
    half = STROKE / 2
    if _distance_to_segment(x, y, *APEX, *LEFT_FOOT) <= half:
        return True
    if _distance_to_segment(x, y, *APEX, *RIGHT_FOOT) <= half:
        return True
    if BAR_TOP <= y <= BAR_BOTTOM:
        # Span the crossbar between the two diagonals at this height.
        progress = (y - APEX[1]) / (LEFT_FOOT[1] - APEX[1])
        left = APEX[0] + (LEFT_FOOT[0] - APEX[0]) * progress
        right = APEX[0] + (RIGHT_FOOT[0] - APEX[0]) * progress
        if left <= x <= right:
            return True
    return False


def _blend(top, bottom, t):
    return tuple(round(a + (b - a) * t) for a, b in zip(top, bottom))


def render(size: int, samples: int = 3) -> bytes:
    """Render the icon as raw RGBA rows, supersampled for smooth edges."""
    rows = bytearray()
    step = 1.0 / (samples + 1)

    for py in range(size):
        rows.append(0)  # PNG filter byte: none
        for px in range(size):
            background_hits = 0
            glyph_hits = 0
            total = 0

            # Supersample: several points per pixel, averaged. Cheap
            # antialiasing, and the diagonals need it badly.
            for sy in range(1, samples + 1):
                for sx in range(1, samples + 1):
                    x = (px + sx * step) / size
                    y = (py + sy * step) / size
                    total += 1
                    if _inside_rounded_square(x, y, CORNER_RADIUS):
                        background_hits += 1
                        if _glyph_coverage(x, y):
                            glyph_hits += 1

            alpha = round(255 * background_hits / total)
            if alpha == 0:
                rows.extend((0, 0, 0, 0))
                continue

            glyph_strength = glyph_hits / total
            colour = _blend(ACCENT_TOP, ACCENT_BOTTOM, py / size)
            pixel = _blend(BACKGROUND, colour, min(1.0, glyph_strength * 1.6))
            rows.extend((*pixel, alpha))

    return bytes(rows)


def write_png(path: Path, size: int) -> None:
    raw = render(size)

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload))
            + kind
            + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for size in (192, 512):
        target = OUT_DIR / f"icon-{size}.png"
        write_png(target, size)
        print(f"wrote {target} ({target.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
