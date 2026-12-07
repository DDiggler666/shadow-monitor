#!/usr/bin/env python3
from pathlib import Path

from PIL import Image, ImageDraw

size = 256
img = Image.new("RGBA", (size, size), (11, 16, 20, 255))
d = ImageDraw.Draw(img)

# background rings
for r, w, c in [(110, 10, (83, 182, 255, 50)), (82, 8, (102, 217, 163, 60)), (54, 8, (255, 179, 71, 70)), (26, 10, (255, 93, 93, 90))]:
    d.ellipse((size / 2 - r, size / 2 - r, size / 2 + r, size / 2 + r), outline=c, width=w)

# center dot
d.ellipse((118, 118, 138, 138), fill=(83, 182, 255, 255))

# wifi arcs
for r in [60, 85, 110]:
    d.arc((size / 2 - r, size / 2 - r, size / 2 + r, size / 2 + r), start=210, end=330, fill=(231, 240, 244, 180), width=8)

# BLE-ish spark
d.line((150, 70, 170, 108, 150, 108, 170, 146), fill=(255, 179, 71, 220), width=8, joint="curve")

out = Path(__file__).resolve().parent / "icon.png"
img.save(out)
print(out)
