#!/usr/bin/env python3
"""Generate FileVault icons (Tauri + web) with Pillow. No network.

A gold padlock on a deep-teal rounded square: shackle arc, lock body,
keyhole. Drawn supersampled, then downscaled.
"""
import io
import struct
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
BG = (4, 47, 46, 255)        # teal-950
GOLD = (245, 197, 66, 255)   # warm gold
GOLD_DARK = (180, 130, 20, 255)
KEYHOLE = (4, 47, 46, 255)


def draw(size: int, pad_ratio: float = 0.0) -> Image.Image:
    scale = 4  # supersample
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(s * pad_ratio)
    radius = int(s * 0.20)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=radius, fill=BG)
    inner = s - 2 * pad
    cx = pad + inner / 2
    # Shackle: thick arc above the body.
    shackle_r = inner * 0.20
    shackle_cy = pad + inner * 0.42
    w = max(2, int(inner * 0.085))
    d.arc(
        [cx - shackle_r, shackle_cy - shackle_r, cx + shackle_r, shackle_cy + shackle_r],
        start=180, end=360, fill=GOLD, width=w,
    )
    # Shackle legs down into the body.
    leg_top = shackle_cy
    leg_bottom = pad + inner * 0.52
    d.line([cx - shackle_r, leg_top, cx - shackle_r, leg_bottom], fill=GOLD, width=w)
    d.line([cx + shackle_r, leg_top, cx + shackle_r, leg_bottom], fill=GOLD, width=w)
    # Body.
    bw, bh = inner * 0.56, inner * 0.40
    bx0, by0 = cx - bw / 2, pad + inner * 0.44
    d.rounded_rectangle(
        [bx0, by0, bx0 + bw, by0 + bh], radius=int(inner * 0.07),
        fill=GOLD, outline=GOLD_DARK, width=max(1, int(inner * 0.012)),
    )
    # Keyhole: circle + slot.
    kr = inner * 0.065
    kcy = by0 + bh * 0.42
    d.ellipse([cx - kr, kcy - kr, cx + kr, kcy + kr], fill=KEYHOLE)
    slot_w = inner * 0.045
    d.polygon(
        [(cx - slot_w / 2, kcy), (cx + slot_w / 2, kcy),
         (cx + slot_w * 0.8, by0 + bh * 0.78), (cx - slot_w * 0.8, by0 + bh * 0.78)],
        fill=KEYHOLE,
    )
    return img.resize((size, size), Image.LANCZOS)


def png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def write_ico(path: Path, sizes=(16, 32, 48, 256)) -> None:
    images = [(size, png_bytes(draw(size))) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for size, data in images:
        entries += struct.pack(
            "<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset
        )
        blobs += data
        offset += len(data)
    path.write_bytes(header + entries + blobs)


def write_icns(path: Path) -> None:
    chunks = [(b"ic07", 128), (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024)]
    body = b""
    for kind, size in chunks:
        data = png_bytes(draw(size))
        body += kind + struct.pack(">I", len(data) + 8) + data
    path.write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> None:
    tauri = ROOT / "src-tauri" / "icons"
    web = ROOT / "web"
    tauri.mkdir(parents=True, exist_ok=True)
    web.mkdir(parents=True, exist_ok=True)
    draw(32).save(tauri / "32x32.png")
    draw(128).save(tauri / "128x128.png")
    draw(256).save(tauri / "128x128@2x.png")
    draw(512).save(tauri / "icon.png")
    write_ico(tauri / "icon.ico")
    write_icns(tauri / "icon.icns")
    draw(192).save(web / "icon-192.png")
    draw(512).save(web / "icon-512.png")
    draw(512, pad_ratio=0.12).save(web / "icon-maskable-512.png")
    draw(180).save(web / "apple-touch-icon.png")
    print("icons written")


if __name__ == "__main__":
    main()
