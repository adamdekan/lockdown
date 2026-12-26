#!/usr/bin/env python3
"""Draws the icon files for Windows and macOS. Needs Pillow."""
import pathlib

from PIL import Image, ImageDraw

here = pathlib.Path(__file__).parent


def icon(size, pad):
    n = 1024
    im = Image.new("RGBA", (n, n))
    d = ImageDraw.Draw(im)
    u = (n - 2 * pad) / 32
    box = lambda a, b, c, e: [pad + a * u, pad + b * u, pad + c * u, pad + e * u]  # noqa: E731
    d.rounded_rectangle(box(0, 0, 32, 32), radius=8 * u, fill="#1f4bff")
    for b in (box(8, 7.5, 12, 26.5), box(8, 22.5, 23, 26.5), box(17, 7.5, 23, 17)):
        d.rectangle(b, fill="white")
    return im.resize((size, size), Image.LANCZOS)


icon(256, 0).save(here / "windows/lockdown.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
icon(1024, 100).save(here / "macos/lockdown.icns")
