"""Generate a multi-resolution Windows .ico file for CryptoWarden using Python stdlib."""

import struct
import zlib
from pathlib import Path


def _png_chunk(tag, data):
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    )


def _encode_png(width, height, rgba):
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _point_in_shield(nx, ny):
    if ny < 0.16 or ny > 0.86:
        return False
    if ny <= 0.50:
        half_w = 0.32
    else:
        t = (ny - 0.50) / 0.36
        half_w = 0.32 * (1.0 - t * t * 0.92)
    return abs(nx - 0.50) <= half_w


def _dist_to_segment(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    denom = vx * vx + vy * vy
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / denom)) if denom else 0.0
    dx, dy = px - (ax + t * vx), py - (ay + t * vy)
    return (dx * dx + dy * dy) ** 0.5


def _render_icon(size):
    buf = bytearray(size * size * 4)
    for y in range(size):
        for x in range(size):
            nx = (x + 0.5) / size
            ny = (y + 0.5) / size
            # Rounded square background (#0f172a)
            dx = max(0.0, abs(nx - 0.5) - 0.30)
            dy = max(0.0, abs(ny - 0.5) - 0.30)
            in_bg = (dx * dx + dy * dy) <= 0.20 * 0.20
            if not in_bg:
                r, g, b, a = 0, 0, 0, 0
            elif _point_in_shield(nx, ny):
                d1 = _dist_to_segment(nx, ny, 0.35, 0.50, 0.46, 0.61)
                d2 = _dist_to_segment(nx, ny, 0.46, 0.61, 0.66, 0.38)
                if min(d1, d2) <= 0.048:
                    r, g, b, a = 248, 250, 252, 255
                else:
                    r, g, b, a = 13, 148, 136, 255
            else:
                r, g, b, a = 15, 23, 42, 255
            idx = (y * size + x) * 4
            buf[idx : idx + 4] = bytes((r, g, b, a))
    return _encode_png(size, size, bytes(buf))


def build_ico(output_path):
    sizes = (16, 32, 48, 256)
    images = [_render_icon(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    for size, png in zip(sizes, images, strict=True):
        w = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", w, w, 0, 0, 1, 32, len(png), offset))
        offset += len(png)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(header + bytes(entries) + b"".join(images))


if __name__ == "__main__":
    build_ico(Path(__file__).resolve().parents[1] / "assets" / "cryptowarden.ico")
