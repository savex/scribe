#!/usr/bin/env python3
"""Writes the desktop app's tray icons (ui-spec 4 *Tray*: the icon shows the state) to
ui/src-tauri/icons/tray/: a record mark, 44 x 44 (22 pt at 2x), one colour per state; not
reachable is an empty ring. Standard library only, so it runs anywhere: python3 scripts/ui/gen-tray-icons.py
"""
import math
import os
import struct
import zlib

SIZE = 44
STATES = {
    "recording": (0x2E, 0x9E, 0x5B),
    "hibernating": (0x4A, 0x7F, 0xD6),
    "degraded": (0xD9, 0x9A, 0x1C),
    "unreachable": (0x8A, 0x8F, 0x98),
}


def coverage(d, edge):
    """How much of a pixel at distance d lies inside a circle of radius edge (anti-aliased)."""
    return max(0.0, min(1.0, edge - d + 0.5))


def pixels(rgb, filled):
    c = (SIZE - 1) / 2
    rows = []
    for y in range(SIZE):
        row = bytearray([0])  # filter: none
        for x in range(SIZE):
            d = math.hypot(x - c, y - c)
            ring = coverage(d, 20) - coverage(d, 16.5)
            dot = coverage(d, 11) if filled else 0.0
            a = max(0.0, min(1.0, ring + dot))
            row += bytes([*rgb, round(a * 255)])
        rows.append(bytes(row))
    return b"".join(rows)


def png(raw):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def main():
    out = os.path.join(os.path.dirname(__file__), "..", "..", "ui", "src-tauri", "icons", "tray")
    os.makedirs(out, exist_ok=True)
    for name, rgb in STATES.items():
        with open(os.path.join(out, f"{name}.png"), "wb") as f:
            f.write(png(pixels(rgb, name != "unreachable")))


if __name__ == "__main__":
    main()
