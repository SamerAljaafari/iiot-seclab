#!/usr/bin/env python3
# Draw red boxes with numbered labels on a copy of a screenshot.
# Usage: annotate.py <in.png> <out.png> "x1,y1,x2,y2,label" ...
import os, sys
from PIL import Image, ImageDraw, ImageFont

src, dst, *boxes = sys.argv[1:]
img = Image.open(src).convert("RGB")
d = ImageDraw.Draw(img)
try:
    font = ImageFont.truetype("DejaVuSans-Bold.ttf", int(os.environ.get("ANNOT_FONT", 26)))
except OSError:
    font = ImageFont.load_default()

for b in boxes:
    x1, y1, x2, y2, label = b.split(",", 4)
    x1, y1, x2, y2 = map(int, (x1, y1, x2, y2))
    d.rectangle([x1, y1, x2, y2], outline=(230, 0, 0), width=int(os.environ.get("ANNOT_W", 5)))
    if label:
        tw, th = d.textbbox((0, 0), label, font=font)[2:]
        lx, ly = x2 + 8, y1 + (y2 - y1 - th) // 2   # label right of the box
        if lx + tw + 12 > img.width:                # no room -> left of the box
            lx = x1 - tw - 20
        d.rectangle([lx - 6, ly - 4, lx + tw + 6, ly + th + 6], fill=(230, 0, 0))
        d.text((lx, ly), label, fill="white", font=font)

img.save(dst)
