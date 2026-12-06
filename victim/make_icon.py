#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_icon.py — buat sagedral.ico + sagedral.png dari sebuah gambar sumber.

Dipakai oleh build.ps1. Gambar sumber (mis. FECT.jpg) di-"letterbox" di atas
latar gelap tema SAGEDRAL (#0f1420) menjadi kotak, lalu disimpan sebagai .ico
multi-ukuran (16..256) dan .png 256x256.

Pemakaian:
    python make_icon.py <sumber.jpg> <keluaran.ico> <keluaran.png>
"""
import sys

from PIL import Image


def main():
    if len(sys.argv) != 4:
        print("pakai: python make_icon.py <sumber> <ico> <png>")
        sys.exit(2)
    src, ico, png = sys.argv[1], sys.argv[2], sys.argv[3]
    im = Image.open(src).convert("RGBA")
    side = max(im.size)
    canvas = Image.new("RGBA", (side, side), (15, 20, 32, 255))  # #0f1420
    canvas.paste(im, ((side - im.width) // 2, (side - im.height) // 2), im)
    canvas = canvas.resize((256, 256), Image.LANCZOS)
    canvas.save(png, format="PNG")
    canvas.save(ico, format="ICO",
                sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print(f"[+] ikon dibuat: {ico} + {png}")


if __name__ == "__main__":
    main()
