#!/usr/bin/env python3
"""Write a placeholder arm64 kernel Image (valid header, branch-to-self body).

Used by CI to test the U-Boot verified boot chain without a full Yocto build.
"""
import struct
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "Image"
size = 4 * 1024 * 1024
hdr = bytearray(64)
struct.pack_into("<I", hdr, 0, 0x14000000)  # b .
struct.pack_into("<Q", hdr, 16, size)       # image_size
struct.pack_into("<Q", hdr, 24, 0xA)        # flags: little endian, 4K pages
hdr[0x38:0x3C] = b"ARM\x64"                  # arm64 Image magic
with open(out, "wb") as f:
    f.write(bytes(hdr) + bytes(size - len(hdr)))
