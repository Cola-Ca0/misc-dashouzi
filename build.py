#!/usr/bin/env python3
"""misc大手子 构建脚本：生成测试 fixture，并把 src 内联成单文件 HTML。"""
import base64
import gzip
import hashlib
import io
import zipfile
import ipaddress
import json
import lzma
import re
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
FIX = ROOT / "tests" / "fixtures"
OUT = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else ROOT / "misc-dashouzi.html"

SIG = b"\x89PNG\r\n\x1a\n"


def chunk(t: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + t + data + struct.pack(">I", zlib.crc32(t + data) & 0xFFFFFFFF)


def make_png(w, h, rows, idat_data=None, extra_chunks=None):
    raw = b"".join(b"\x00" + r for r in rows)
    if idat_data is None:
        idat_data = zlib.compress(raw, 9)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    out = SIG + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat_data)
    for t, d in extra_chunks or []:
        out += chunk(t, d)
    return out + chunk(b"IEND", b"")


def make_png_raw(w, h, bit_depth, color_type, raw, extra_chunks=None, interlace=0):
    ihdr = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, interlace)
    out = SIG + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9))
    for t, d in extra_chunks or []:
        out += chunk(t, d)
    return out + chunk(b"IEND", b"")


def fixture_gray4_padding():
    w, h = 13, 5
    rb = (w * 4 + 7) // 8
    raw = b""
    for y in range(h):
        row = bytearray(rb)
        for x in range(w):
            v = (x * 3 + y) % 16
            if x % 2 == 0:
                row[x // 2] |= v << 4
            else:
                row[x // 2] |= v
        raw += b"\x00" + bytes(row)
    return make_png_raw(w, h, 4, 0, raw)


def gradient_rows(w, h):
    rows = []
    for y in range(h):
        r = bytearray()
        for x in range(w):
            r += bytes(((x * 4) & 255, (y * 8) & 255, ((x + y) * 3) & 255))
        rows.append(bytes(r))
    return rows


def embed_lsb(rows, msg: bytes):
    bits = "".join(f"{b:08b}" for b in msg)
    idx = 0
    out = []
    for row in rows:
        r = bytearray(row)
        for i in range(len(r)):
            if idx < len(bits):
                r[i] = (r[i] & 0xFE) | int(bits[idx])
                idx += 1
        out.append(bytes(r))
    assert idx == len(bits), f"message too long: {idx}/{len(bits)}"
    return out


def fixture_second_stream():
    w, h = 64, 32
    a = gradient_rows(w, h)
    b = embed_lsb(gradient_rows(w, h), b"flag{second_stream_lsb}")
    idat = zlib.compress(b"".join(b"\x00" + r for r in a), 9) + zlib.compress(b"".join(b"\x00" + r for r in b), 9)
    return make_png(w, h, a, idat_data=idat)


def fixture_bad_crc_height():
    w, h = 32, 48
    png = bytearray(make_png(w, h, gradient_rows(w, h)))
    png[20:24] = struct.pack(">I", 24)  # 改高度，保留旧 CRC
    return bytes(png)


def fixture_crc_fixed_height():
    """改高度并把 IHDR CRC 一并重算：CRC 爆破只能得到假尺寸，必须靠 IDAT 行数。"""
    w, h = 32, 48
    png = bytearray(make_png(w, h, gradient_rows(w, h)))
    png[20:24] = struct.pack(">I", 24)
    crc = zlib.crc32(b"IHDR" + bytes(png[16:29])) & 0xFFFFFFFF
    png[29:33] = struct.pack(">I", crc)
    return bytes(png)


def fixture_height_extra():
    w, h, real_h = 32, 16, 24
    rows = gradient_rows(w, h=real_h)
    raw = b"".join(b"\x00" + r for r in rows)
    return make_png(w, h, rows[:h], idat_data=zlib.compress(raw, 9))


def _make_bmp_indexed(w, h, bpp, indices, palette_bgr):
    row_size = ((bpp * w + 31) // 32) * 4
    pixels = bytearray(row_size * h)
    for y in range(h):
        for x in range(w):
            idx = indices[y * w + x] & ((1 << bpp) - 1)
            bit_pos = x * bpp
            byte = y * row_size + (bit_pos >> 3)
            shift = 8 - bpp - (bit_pos & 7)
            pixels[byte] |= idx << shift
    palette = b"".join(bytes(c) + b"\x00" for c in palette_bgr)
    off = 14 + 40 + len(palette)
    size = off + len(pixels)
    fh = b"BM" + struct.pack("<IHHI", size, 0, 0, off)
    dib = struct.pack("<IiiHHIIiiII", 40, w, -h, 1, bpp, 0, len(pixels), 2835, 2835,
                      len(palette_bgr), 0)
    return fh + dib + palette + bytes(pixels)


def fixture_bmp_4bit_lsb():
    w = h = 16
    msg = b"flag{bmp_4bit}"
    bits = "".join(f"{b:08b}" for b in msg)
    idx = [(i * 7) % 16 for i in range(w * h)]
    for j, bit in enumerate(bits):
        idx[j] = (idx[j] & 0xFE) | int(bit)
    pal = [(i * 17, i * 17, i * 17) for i in range(16)]
    return _make_bmp_indexed(w, h, 4, idx, pal)


def fixture_bmp_1bit_lsb():
    w = h = 16
    msg = b"flag{bmp_1bit}"
    bits = "".join(f"{b:08b}" for b in msg)
    idx = [i % 2 for i in range(w * h)]
    for j, bit in enumerate(bits):
        idx[j] = (idx[j] & 0xFE) | int(bit)
    pal = [(0, 0, 0), (255, 255, 255)]
    return _make_bmp_indexed(w, h, 1, idx, pal)


def fixture_bmp_gap():
    w, h = 16, 8
    palette = bytes(1024)
    row_size = ((8 * w + 31) // 32) * 4
    pixels = b"\x00" * (row_size * h)
    gap = b"flag{bmp_gap}" + b"\x00" * 32
    palette_end = 14 + 40 + 1024
    off = palette_end + len(gap)
    size = off + len(pixels)
    fh = b"BM" + struct.pack("<IHHI", size, 0, 0, off)
    dib = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 8, 0, len(pixels), 2835, 2835, 256, 0)
    return fh + dib + palette + gap + pixels


def fixture_bmp_bad_colors():
    w = h = 1
    row_size = 4
    pixels = b"\x00" * row_size
    off = 54
    dib = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 8, 0, len(pixels), 2835, 2835, 0xFFFFFFFF, 0)
    fh = b"BM" + struct.pack("<IHHI", off + len(pixels), 0, 0, off)
    return fh + dib + pixels


def fixture_jpeg_exif():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), (40, 90, 140)).save(buf, "JPEG", quality=80)
    jpg = buf.getvalue()
    # EXIF APP1
    text = "this_is_password".encode("utf-16-le") + b"\x00\x00"
    tiff = b"II" + struct.pack("<H", 42) + struct.pack("<I", 8)
    data_off = 8 + 2 + 12 + 4
    entry = struct.pack("<HHI", 0x9C9C, 1, len(text)) + struct.pack("<I", data_off)
    ifd = struct.pack("<H", 1) + entry + struct.pack("<I", 0)
    tiff = tiff + ifd + text
    payload = b"Exif\x00\x00" + tiff
    app1 = b"\xFF\xE1" + struct.pack(">H", len(payload) + 2) + payload
    jpg = jpg[:2] + app1 + jpg[2:]
    return jpg + b"\nflag{jpeg_trailer}\n"


def _tiff_xp(tag, text):
    data = text.encode("utf-16-le") + b"\x00\x00"
    header = b"II" + struct.pack("<H", 42) + struct.pack("<I", 8)
    data_off = 8 + 2 + 12 + 4
    ifd = struct.pack("<H", 1) + struct.pack("<HHI", tag, 1, len(data)) + struct.pack("<I", data_off) + struct.pack("<I", 0)
    return header + ifd + data


def _tiff_ascii(tag, text):
    data = text.encode() + b"\x00"
    header = b"II" + struct.pack("<H", 42) + struct.pack("<I", 8)
    data_off = 8 + 2 + 12 + 4
    ifd = struct.pack("<H", 1) + struct.pack("<HHI", tag, 2, len(data)) + struct.pack("<I", data_off) + struct.pack("<I", 0)
    return header + ifd + data


def _jpeg_with_segments(segments):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (48, 48), (90, 120, 60)).save(buf, "JPEG", quality=80)
    jpg = buf.getvalue()
    return jpg[:2] + b"".join(segments) + jpg[2:]


def fixture_jpeg_xmp():
    xmp = b"http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta>flag{xmp}</x:xmpmeta>"
    seg = b"\xFF\xE1" + struct.pack(">H", len(xmp) + 2) + xmp
    return _jpeg_with_segments([seg])


def fixture_jpeg_multi_exif():
    t1 = _tiff_xp(0x9C9C, "first_exif")
    app1 = b"Exif\x00\x00" + t1
    seg1 = b"\xFF\xE1" + struct.pack(">H", len(app1) + 2) + app1
    t2 = _tiff_xp(0x9C9E, "second_exif")
    app13 = b"Photoshop 3.0\x00" + b"8BIM\x04\x04\x00\x00\x00\x00\x00\x00" + b"Exif\x00\x00" + t2
    seg13 = b"\xFF\xED" + struct.pack(">H", len(app13) + 2) + app13
    return _jpeg_with_segments([seg1, seg13])


def fixture_ico_lsb():
    w = h = 64
    png = make_png(w, h, embed_lsb(gradient_rows(w, h), b"flag{ico_lsb}"))
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 64, 64, 0, 0, 1, 32, len(png), 22)
    return header + entry + png


def fixture_svg_embedded():
    w = h = 64
    png = make_png(w, h, embed_lsb(gradient_rows(w, h), b"flag{svg_lsb}"))
    b64 = base64.b64encode(png).decode()
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><!-- misc-dashouzi fixture --><image width="64" height="64" href="data:image/png;base64,{b64}"/></svg>'
    return svg.encode()


def fixture_two_idat_streams():
    w, h = 32, 16
    a = gradient_rows(w, h)
    b = [bytes((v + 37) & 255 for v in row) for row in a]
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (SIG + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"".join(b"\x00" + r for r in a), 9))
            + chunk(b"IDAT", zlib.compress(b"".join(b"\x00" + r for r in b), 9))
            + chunk(b"IEND", b""))


ADAM7_PASSES = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)]


def make_adam7_png(w, h, rows, channels=3, color_type=2, extra_chunks=None):
    """8-bit Adam7 编码：按 7 个 pass 取像素，各自 filter0 后拼接。"""
    raw = b""
    for (x0, y0, dx, dy) in ADAM7_PASSES:
        y = y0
        while y < h:
            row = bytearray()
            x = x0
            while x < w:
                row += rows[y][x * channels:(x + 1) * channels]
                x += dx
            raw += b"\x00" + bytes(row)
            y += dy
    ihdr = struct.pack(">IIBBBBB", w, h, 8, color_type, 0, 0, 1)
    out = SIG + chunk(b"IHDR", ihdr)
    for t, d in extra_chunks or []:
        out += chunk(t, d)
    return out + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def fixture_adam7_lsb():
    w, h = 64, 32
    rows = embed_lsb(gradient_rows(w, h), b"flag{adam7_lsb}")
    return make_adam7_png(w, h, rows)


def fixture_adam7_rgba():
    w, h = 48, 24
    rows = [bytes(v for x in range(w) for v in ((x * 4) & 255, (y * 8) & 255, ((x + y) * 3) & 255, 255)) for y in range(h)]
    rows = embed_lsb_channel_bit(rows, b"flag{adam7_rgba}", channel=0, bit=0, channels=4)
    return make_adam7_png(w, h, rows, channels=4, color_type=6)


def fixture_svg_comment():
    w = h = 64
    png = make_png(w, h, embed_lsb(gradient_rows(w, h), b"flag{svg_comment}"))
    b64 = base64.b64encode(png).decode()
    svg = ('<!-- exported by fixture -->\n'
           '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64">'
           f'<image width="64" height="64" href="data:image/png;base64,{b64}"/></svg>')
    return svg.encode()


def embed_lsb_channel_bit(rows, msg, channel=1, bit=3, channels=3):
    bits = "".join(f"{b:08b}" for b in msg)
    idx = 0
    out = []
    for row in rows:
        r = bytearray(row)
        for px in range(0, len(r), channels):
            if idx < len(bits):
                i = px + channel
                r[i] = (r[i] & ~(1 << bit)) | (int(bits[idx]) << bit)
                idx += 1
        out.append(bytes(r))
    assert idx == len(bits), f"message too long: {idx}/{len(bits)}"
    return out


def fixture_deep_lsb():
    w, h = 64, 32
    rows = embed_lsb_channel_bit(gradient_rows(w, h), b"flag{deep_lsb}", channel=1, bit=3)
    return make_png(w, h, rows)


def fixture_gray16_hi():
    w, h = 64, 32
    msg = b"flag{gray16_hi}"
    bits = "".join(f"{b:08b}" for b in msg)
    raw = b""
    for y in range(h):
        row = bytearray()
        for x in range(w):
            i = y * w + x
            bit = int(bits[i]) if i < len(bits) else 0
            v = (bit << 8) | (i & 0xFF)
            row += struct.pack(">H", v)
        raw += b"\x00" + bytes(row)
    return make_png_raw(w, h, 16, 0, raw)


def fixture_zip_deflated():
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        _zip_add(z, "flag.txt", b"flag{zip_deflated}", zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def fixture_zip_two_streams():
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        _zip_add(z, "a.bin", gzip.compress(b"flag{entry_one}", mtime=0), zipfile.ZIP_STORED)
        _zip_add(z, "b.bin", gzip.compress(b"flag{entry_two}", mtime=0), zipfile.ZIP_STORED)
    return buf.getvalue()


def fixture_iend_trailer():
    w, h = 16, 16
    return make_png(w, h, gradient_rows(w, h)) + b"flag{iend_trailer}"


def fixture_nested_png():
    layer = make_png(8, 8, gradient_rows(8, 8))
    for i in range(6):
        layer = make_png(8, 8, gradient_rows(8, 8), extra_chunks=[(b"tEXt", b"x\x00" + b"layer" + bytes([i]))]) + zlib.compress(layer, 9)
    return layer


def fixture_plte_unused():
    w = h = 16
    rb = (w * 4 + 7) // 8
    rows = []
    for y in range(h):
        row = bytearray(rb)
        for x in range(w):
            v = (x + y) % 4
            if x % 2 == 0:
                row[x // 2] |= v << 4
            else:
                row[x // 2] |= v
        rows.append(bytes(row))
    raw = b"".join(b"\x00" + r for r in rows)
    pal = bytearray(16 * 3)
    for i in range(4):
        pal[i * 3:i * 3 + 3] = bytes([i * 40, 255 - i * 40, 80 + i * 10])
    msg = b"flag{plte_unused}"
    pal[12:12 + len(msg)] = msg
    ihdr = struct.pack(">IIBBBBB", w, h, 4, 3, 0, 0, 0)
    return (SIG + chunk(b"IHDR", ihdr) + chunk(b"PLTE", bytes(pal))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def fixture_apng_lsb():
    from PIL import Image
    w = h = 32
    plain = [bytes(v for x in range(w) for v in ((x * 4) & 255, (y * 8) & 255, ((x + y) * 3) & 255)) for y in range(h)]
    hidden = embed_lsb(plain, b"flag{apng_lsb}")
    f0 = Image.new("RGB", (w, h), (20, 40, 60))
    f1 = Image.frombytes("RGB", (w, h), b"".join(hidden))
    buf = io.BytesIO()
    f0.save(buf, format="PNG", save_all=True, append_images=[f1], duration=100, loop=0)
    return buf.getvalue()


def fixture_apng_palette():
    from PIL import Image
    w = h = 32
    pal = _gif_gray_palette()
    msg = b"flag{apng_pal}"
    bits = "".join(f"{b:08b}" for b in msg)
    idx = [(i * 7) % 256 for i in range(w * h)]
    for j, bit in enumerate(bits):
        idx[j] = (idx[j] & 0xFE) | int(bit)
    f0 = Image.new("P", (w, h)); f0.putpalette(pal); f0.putdata([0] * (w * h))
    f1 = Image.new("P", (w, h)); f1.putpalette(pal); f1.putdata(idx)
    buf = io.BytesIO()
    f0.save(buf, format="PNG", save_all=True, append_images=[f1], duration=100, loop=0)
    return buf.getvalue()


def fixture_apng_subframe():
    w = h = 32
    fw = fh = 16
    msg = b"flag{apng_sub}"
    bits = "".join(f"{b:08b}" for b in msg)
    idx = [(i * 7) % 256 for i in range(fw * fh)]
    for j, bit in enumerate(bits):
        idx[j] = (idx[j] & 0xFE) | int(bit)
    raw0 = b"".join(b"\x00" + bytes([0] * w) for _ in range(h))
    raw1 = b"".join(b"\x00" + bytes(idx[y * fw:(y + 1) * fw]) for y in range(fh))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 3, 0, 0, 0)
    fctl0 = struct.pack(">IIIIIHHBB", 0, w, h, 0, 0, 100, 1, 0, 0)
    fctl1 = struct.pack(">IIIIIHHBB", 1, fw, fh, 8, 8, 100, 1, 0, 0)
    return (SIG + chunk(b"IHDR", ihdr) + chunk(b"PLTE", bytes(_gif_gray_palette()))
            + chunk(b"acTL", struct.pack(">II", 2, 0))
            + chunk(b"fcTL", fctl0) + chunk(b"IDAT", zlib.compress(raw0, 9))
            + chunk(b"fcTL", fctl1)
            + chunk(b"fdAT", struct.pack(">I", 2) + zlib.compress(raw1, 9))
            + chunk(b"IEND", b""))


def fixture_tiff_tag():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), (30, 60, 90)).save(buf, format="TIFF", tiffinfo={270: "flag{tiff_tag}"})
    return buf.getvalue()


def fixture_webp_exif():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), (20, 40, 60)).save(
        buf, format="WEBP", exif=_tiff_ascii(270, "flag{webp_exif}"))
    return buf.getvalue()


def fixture_palette_png():
    from PIL import Image
    im = Image.new("P", (32, 32))
    im.putpalette([i % 256 for i in range(768)])
    px = im.load()
    for y in range(32):
        for x in range(32):
            px[x, y] = (x * y) % 256
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


def fixture_gray16_png():
    from PIL import Image
    import numpy as np
    a = (np.arange(64 * 64, dtype=np.uint16).reshape(64, 64) * 7) & 0xFFFF
    buf = io.BytesIO()
    Image.fromarray(a).save(buf, "PNG")
    return buf.getvalue()


def fixture_text_chunk():
    w, h = 16, 16
    return make_png(w, h, gradient_rows(w, h), extra_chunks=[(b"tEXt", b"Comment\x00flag{text_chunk}")])


def fixture_ztxt():
    data = b"Comment\x00\x00" + zlib.compress(b"flag{ztxt}", 9)
    return make_png(16, 16, gradient_rows(16, 16), extra_chunks=[(b"zTXt", data)])


def fixture_itxt():
    data = b"Comment\x00\x00\x00en\x00\x00flag{itxt}"
    return make_png(16, 16, gradient_rows(16, 16), extra_chunks=[(b"iTXt", data)])


def fixture_padded_stream():
    w, h = 48, 24
    a = gradient_rows(w, h)
    b = embed_lsb(gradient_rows(w, h), b"flag{padded_stream}")
    idat = (zlib.compress(b"".join(b"\x00" + r for r in a), 9)
            + b"PADPADPADPADPADPADPADPAD"
            + zlib.compress(b"".join(b"\x00" + r for r in b), 9)
            + b"TAIL")
    return make_png(w, h, a, idat_data=idat)


def fixture_unused_data():
    w, h = 16, 16
    raw = b"".join(b"\x00" + r for r in gradient_rows(w, h))
    idat = zlib.compress(raw, 9) + b"flag{unused_data}"
    return make_png(w, h, gradient_rows(w, h), idat_data=idat)


def fixture_lzma_rest():
    """IDAT 首流之后跟一段 LZMA 单独格式（无魔数，只能靠属性字节认）。"""
    w, h = 16, 16
    rows = gradient_rows(w, h)
    idat = zlib.compress(b"".join(b"\x00" + r for r in rows), 9) \
        + lzma.compress(b"flag{lzma_rest}", format=lzma.FORMAT_ALONE)
    return make_png(w, h, rows, idat_data=idat)


def _gif_gray_palette():
    pal = []
    for i in range(256):
        pal += [i, i, i]
    return pal


def _gif_frame(indices, w, h, palette):
    from PIL import Image
    im = Image.new("P", (w, h))
    im.putpalette(palette)
    im.putdata(indices)
    return im


def fixture_gif_lzw():
    w = h = 32
    idx0 = [(i * 7) % 256 for i in range(w * h)]
    msg = b"flag{gif_lzw}"
    bits = "".join(f"{b:08b}" for b in msg)
    idx1 = [(i * 7) % 256 for i in range(w * h)]
    for j, bit in enumerate(bits):
        idx1[j] = (idx1[j] & 0xFE) | int(bit)
    pal = _gif_gray_palette()
    buf = io.BytesIO()
    _gif_frame(idx0, w, h, pal).save(buf, format="GIF", save_all=True,
                                     append_images=[_gif_frame(idx1, w, h, pal)],
                                     optimize=False, disposal=2, loop=0)
    return buf.getvalue()


def fixture_gif_interlaced():
    w = h = 32
    msg = b"flag{gif_interlace}"
    bits = "".join(f"{b:08b}" for b in msg)
    idx = [(i * 7) % 256 for i in range(w * h)]
    for j, bit in enumerate(bits):
        idx[j] = (idx[j] & 0xFE) | int(bit)
    buf = io.BytesIO()
    _gif_frame(idx, w, h, _gif_gray_palette()).save(buf, format="GIF", interlace=True)
    return buf.getvalue()


def fixture_gif_comment():
    base = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff")
    msg = b"flag{gif_comment}"
    comment = b"\x21\xFE" + bytes([len(msg)]) + msg + b"\x00"
    rest = (b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")
    return base + comment + rest


def fixture_gif_trailer():
    gif = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!"
           b"\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")
    return gif + b"flag{gif_trailer}"


def _zip_add(z, name, data, method):
    """固定时间戳，保证单文件构建可复现。"""
    import zipfile
    zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = method
    z.writestr(zi, data)


def fixture_tga():
    import struct
    w, h = 16, 16
    hdr = bytes([0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0]) + struct.pack("<HH", w, h) + bytes([24, 0x20])
    px = bytearray()
    for y in range(h):
        for x in range(w):
            px += bytes([(x * 16) & 255, (y * 16) & 255, (x ^ y) & 255])
    return hdr + bytes(px)


def fixture_tga_rle():
    import struct
    w, h = 16, 16
    hdr = bytes([0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0]) + struct.pack("<HH", w, h) + bytes([24, 0x20])
    px = bytearray()
    for y in range(h):
        px += bytes([0x8F, y, 255 - y, 255])
    return hdr + bytes(px)


def fixture_bzip2():
    import bz2
    return bz2.compress(b"flag{bzip2_layers} " + b"padding " * 64, 9)


def _psd_packbits(data):
    out = bytearray()
    i = 0
    while i < len(data):
        n = min(128, len(data) - i)
        out.append(n - 1)
        out += data[i:i + n]
        i += n
    return bytes(out)


def _psd_rle_channel(rows):
    packed = [_psd_packbits(r) for r in rows]
    return struct.pack(">H", 1) + b"".join(struct.pack(">H", len(p)) for p in packed) + b"".join(packed)


def _psd_pascal4(name):
    raw = bytes([len(name)]) + name.encode("latin1")
    return raw + b"\x00" * ((-len(raw)) % 4)


def _psd_layer(name, rows, visible, w=16, h=16):
    # 三个通道同数据即可；通道数据统一追加在全部图层记录之后
    data = b"".join(_psd_rle_channel(rows) for _ in range(3))
    rec = struct.pack(">iiii", 0, 0, h, w) + struct.pack(">H", 3)
    for c in range(3):
        rec += struct.pack(">hI", c, len(data) // 3)
    rec += b"8BIMnorm" + bytes([255, 0, 0x08 | (0 if visible else 0x02), 0])
    u = name.encode("utf-16-be")
    extra = struct.pack(">I", 0) + struct.pack(">I", 0) + _psd_pascal4(name)
    extra += b"8BIMluni" + struct.pack(">I", len(u) + 4) + struct.pack(">I", len(u)) + u
    rec += struct.pack(">I", len(extra)) + extra
    return rec, data


def fixture_psd():
    w = h = 16
    vis = [bytes(((x * 16) & 255) for x in range(w)) for _ in range(h)]
    hid = [bytes((255 if x == y else 0) for x in range(w)) for y in range(h)]
    rec1, data1 = _psd_layer("background", vis, True, w, h)
    rec2, data2 = _psd_layer("flag{psd_hidden_layer}", hid, False, w, h)
    layer_info = struct.pack(">h", 2) + rec1 + rec2 + data1 + data2
    layer_mask = struct.pack(">I", len(layer_info)) + layer_info + struct.pack(">I", 0)

    comp_rows = []
    for c in range(3):
        for y in range(h):
            if c == 0:
                comp_rows.append(bytes(((x * 16) & 255) for x in range(w)))
            elif c == 1:
                comp_rows.append(bytes((y * 16) & 255 for _ in range(w)))
            else:
                comp_rows.append(bytes([0x40] * w))
    # 合成图用 ZIP（compression 2）：同时覆盖「图层 RLE + 合成图 ZIP」两条路径
    comp = struct.pack(">H", 2) + zlib.compress(b"".join(comp_rows), 9)

    res = b"8BIM" + struct.pack(">H", 1000) + b"\x00\x00" + struct.pack(">I", 16) + b"Adobe Photoshop\x00"
    hdr = b"8BPS" + struct.pack(">H", 1) + b"\x00" * 6 + struct.pack(">HIIHH", 3, h, w, 8, 3)
    return hdr + struct.pack(">I", 0) + struct.pack(">I", len(res)) + res + struct.pack(">I", len(layer_mask)) + layer_mask + comp + b"flag{psd_tail}"


def _sqlite_bytes(utf16=False, flag="flag{sqlite_row_data}"):
    import sqlite3
    conn = sqlite3.connect(":memory:")
    if utf16:
        conn.execute("PRAGMA encoding='UTF-16le'")
    conn.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, name TEXT, value TEXT)")
    conn.execute("INSERT INTO secrets (name, value) VALUES (?, ?)", ("cover", "nothing to see here"))
    conn.execute("INSERT INTO secrets (name, value) VALUES (?, ?)", ("flag", flag))
    conn.execute("INSERT INTO secrets (name, value) VALUES (?, ?)", ("ovfl", "A" * 5000 + "flag{sqlite_overflow}"))
    conn.commit()
    data = conn.serialize()
    conn.close()
    return data


def fixture_sqlite_rows():
    return _sqlite_bytes(False)


def fixture_sqlite_utf16():
    return _sqlite_bytes(True, "flag{sqlite_utf16}")


def fixture_flac():
    def block(typ, data, last=False):
        return bytes([(0x80 if last else 0) | typ]) + len(data).to_bytes(3, "big") + data

    packed = (44100 << 44) | (1 << 41) | (15 << 36)   # 2 声道，16 位
    si = struct.pack(">HH", 4096, 4096) + b"\x00" * 6 + packed.to_bytes(8, "big") + b"\x00" * 16
    vendor = b"misc-dashouzi"
    comments = [b"TITLE=flag{flac_vorbis}", b"ARTIST=CTF"]
    vc = struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", len(comments))
    for c in comments:
        vc += struct.pack("<I", len(c)) + c
    pad = b"\x00" * 16 + b"flag{flac_padding}"
    app = b"TEST" + b"flag{flac_app}"
    pic_data = b"\x89PNG\r\n\x1a\n" + b"flag{flac_picture}"
    mime, desc = b"image/png", b"cover"
    pic = struct.pack(">I", 3) + struct.pack(">I", len(mime)) + mime
    pic += struct.pack(">I", len(desc)) + desc
    pic += struct.pack(">IIII", 1, 1, 24, 0) + struct.pack(">I", len(pic_data)) + pic_data
    return b"fLaC" + block(0, si) + block(4, vc) + block(1, pad) + block(2, app) + block(6, pic, True) + b"\xff\xf8\x69\x08" + b"\x00" * 16


def fixture_git_blob():
    data = b"flag{git_loose_blob}\n"
    return zlib.compress(b"blob " + str(len(data)).encode() + b"\x00" + data, 9)


def fixture_unicode_tag():
    def tags(s):
        return "".join(chr(0xE0000 + ord(c)) for c in s)

    def vs(s):
        out = ""
        for ch in s:
            b = ord(ch)
            out += chr(0xFE00 + (b >> 4)) + chr(0xFE00 + (b & 15))
        return out

    text = "normal-looking sentence " + tags("flag{unicode_tag_stego}") + " end\n" + vs("flag{vs_stego}") + "\n"
    return text.encode("utf-8")


def _iso_dirrec(name, lba, size, is_dir):
    nb = name if isinstance(name, bytes) else name.encode("ascii")
    rec = bytearray(33)
    rec[2:6] = struct.pack("<I", lba)
    rec[6:10] = struct.pack(">I", lba)
    rec[10:14] = struct.pack("<I", size)
    rec[14:18] = struct.pack(">I", size)
    rec[18:25] = bytes([124, 1, 1, 0, 0, 0, 0])
    rec[25] = 0x02 if is_dir else 0
    rec[28:30] = struct.pack("<H", 1)
    rec[30:32] = struct.pack(">H", 1)
    rec[32] = len(nb)
    rec += nb
    if len(rec) % 2:
        rec.append(0)
    rec[0] = len(rec)
    return bytes(rec)


def fixture_iso():
    S = 2048
    vol = 21
    img = bytearray(S * vol)
    flag = b"flag{iso9660_file}\n"
    pvd = bytearray(S)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"CTFISO".ljust(32, b" ")
    pvd[40:72] = b"FLAGDISK".ljust(32, b" ")
    pvd[80:84] = struct.pack("<I", vol)
    pvd[84:88] = struct.pack(">I", vol)
    pvd[128:130] = struct.pack("<H", S)
    pvd[130:132] = struct.pack(">H", S)
    pvd[132:136] = struct.pack("<I", 10)
    pvd[136:140] = struct.pack(">I", 10)
    root = _iso_dirrec(b"\x00", 18, S, True)
    pvd[156:156 + len(root)] = root
    img[16 * S:17 * S] = pvd
    term = bytearray(S)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1
    img[17 * S:18 * S] = term
    entries = (_iso_dirrec(b"\x00", 18, S, True) + _iso_dirrec(b"\x01", 18, S, True)
               + _iso_dirrec(b"FLAG.TXT;1", 19, len(flag), False) + _iso_dirrec(b"NOTE.TXT;1", 20, 4, False))
    img[18 * S:18 * S + len(entries)] = entries
    img[19 * S:19 * S + len(flag)] = flag
    img[20 * S:20 * S + 4] = b"note"
    return bytes(img) + b"flag{iso_tail}"


def _mp4_box(typ, payload):
    return struct.pack(">I", 8 + len(payload)) + typ + payload


def fixture_mp4():
    data = _mp4_box(b"data", struct.pack(">II", 1, 0) + b"flag{mp4_meta}")
    data2 = _mp4_box(b"data", struct.pack(">II", 1, 0) + b"flag{mp4_comment}")
    ilst = _mp4_box(b"\xa9nam", data) + _mp4_box(b"\xa9cmt", data2)
    meta = b"\x00\x00\x00\x00" + _mp4_box(b"hdlr", b"\x00" * 24) + _mp4_box(b"ilst", ilst)
    mvhd = b"\x00" * 12 + struct.pack(">II", 1000, 5000) + b"\x00" * 80
    moov = _mp4_box(b"moov", _mp4_box(b"mvhd", mvhd) + _mp4_box(b"udta", _mp4_box(b"meta", meta)))
    ftyp = _mp4_box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2mp41")
    free = _mp4_box(b"free", b"flag{mp4_free}")
    mdat = _mp4_box(b"mdat", b"\x00" * 32)
    return ftyp + moov + free + mdat + b"flag{mp4_tail}"

def _lzw_encode(data):
    dict_ = {bytes([i]): i for i in range(256)}
    next_code = 258
    width = 9
    out = bytearray()
    state = {"buf": 0, "cnt": 0}

    def emit(code):
        state["buf"] = (state["buf"] << width) | code
        state["cnt"] += width
        while state["cnt"] >= 8:
            state["cnt"] -= 8
            out.append((state["buf"] >> state["cnt"]) & 255)
        state["buf"] &= (1 << state["cnt"]) - 1

    emit(256)
    w = b""
    for byte in data:
        wc = w + bytes([byte])
        if wc in dict_:
            w = wc
        else:
            emit(dict_[w])
            if next_code < 4096:
                dict_[wc] = next_code
                next_code += 1
                if next_code == (1 << width) - 1 and width < 12:
                    width += 1
            w = bytes([byte])
    if w:
        emit(dict_[w])
    emit(257)
    if state["cnt"]:
        out.append((state["buf"] << (8 - state["cnt"])) & 255)
    return bytes(out)


def fixture_xz_multiblock():
    data = b"flag{xz_block_one} " * 200 + b"flag{xz_block_two} " * 200
    try:
        import subprocess
        out = subprocess.run(["xz", "--format=xz", "--block-size=1024", "-c"], input=data,
                             capture_output=True, check=True).stdout
        if out:
            return out
    except Exception:
        pass
    return lzma.compress(data, format=lzma.FORMAT_XZ)


def fixture_xz_concat():
    a = lzma.compress(b"flag{xz_first} " * 40)
    b = lzma.compress(b"flag{xz_second} " * 40, check=lzma.CHECK_CRC32)
    return a + bytes([0, 0, 0, 0]) + b


def fixture_macho():
    flag = b"flag{macho_section}"
    seg_header = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 0x100000000, 0x1000, 0, 0x200, 7, 5, 1, 0)
    section = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0x100000100, len(flag), 0x100, 4, 0, 0, 0x80000400, 0, 0, 0)
    main = struct.pack("<IIQQ", 0x80000028, 24, 0x100, 0)
    sizeofcmds = len(seg_header) + len(section) + len(main)
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 2, sizeofcmds, 0, 0)
    body = hdr + seg_header + section + main
    body += bytes(0x100 - len(body)) + flag
    body += bytes(0x200 - len(body))
    return body + b"flag{macho_tail}"


def fixture_macho_bss():
    flag = b"flag{macho_bss}"
    text_seg = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 0x100000000, 0x1000, 0, 0x400, 7, 5, 1, 0)
    text_sect = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0x100000300, len(flag), 0x300, 4, 0, 0, 0x80000400, 0, 0, 0)
    data_seg = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__DATA", 0x100001000, 0x100000, 0x400, 0, 3, 3, 1, 0)
    bss_sect = struct.pack("<16s16sQQIIIIIIII", b"__bss", b"__DATA", 0x100001000, 0x80000, 0, 4, 0, 0, 0x1, 0, 0, 0)
    main = struct.pack("<IIQQ", 0x80000028, 24, 0x300, 0)
    sizeofcmds = len(text_seg) + len(text_sect) + len(data_seg) + len(bss_sect) + len(main)
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 4, sizeofcmds, 0, 0)
    body = hdr + text_seg + text_sect + data_seg + bss_sect + main
    body += bytes(0x300 - len(body)) + flag
    body += bytes(0x400 - len(body))
    return body + b"flag{macho_bss_tail}"


def fixture_macho_be64():
    flag = b"flag{macho_be64}"
    seg = struct.pack(">II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 0x100000000, 0x1000, 0, 0x400, 7, 5, 1, 0)
    sect = struct.pack(">16s16sQQIIIIIIII", b"__text", b"__TEXT", 0x100000200, len(flag), 0x200, 4, 0, 0, 0x80000400, 0, 0, 0)
    main = struct.pack(">IIQQ", 0x80000028, 24, 0x200, 0)
    sizeofcmds = len(seg) + len(sect) + len(main)
    hdr = struct.pack(">IiiIIIII", 0xFEEDFACF, 0x01000012, 3, 2, 2, sizeofcmds, 0, 0)
    body = hdr + seg + sect + main
    body += bytes(0x200 - len(body)) + flag
    body += bytes(0x400 - len(body))
    return body + b"flag{macho_be64_tail}"


def fixture_macho_fat64():
    inner = fixture_macho()
    off = 0x100
    hdr = struct.pack(">II", 0xCAFEBABF, 1)
    arch = struct.pack(">iiQQII", 0x01000007, 3, off, len(inner), 0, 0)
    return hdr + arch + bytes(off - len(hdr) - len(arch)) + inner


def fixture_xz_text():
    data = b"flag{xz_stream} " * 50
    return lzma.compress(data, format=lzma.FORMAT_XZ)


def fixture_xz_tail():
    data = b"flag{xz_body} " * 20
    return lzma.compress(data, format=lzma.FORMAT_XZ) + b"flag{xz_tail}"


def fixture_xz_crc32():
    data = b"flag{xz_crc32} " * 40
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)


def fixture_xz_delta():
    data = b"flag{xz_delta_filter} " * 40
    filters = [{"id": lzma.FILTER_DELTA, "dist": 4}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return lzma.compress(data, format=lzma.FORMAT_XZ, filters=filters)


def fixture_xz_bcj():
    data = b"flag{xz_bcj_unsupported} " * 40
    filters = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return lzma.compress(data, format=lzma.FORMAT_XZ, filters=filters)


def _bcj_sample():
    buf = bytearray()
    for i in range(2000):
        buf += bytes([0xE8]) + (i * 7 % 0x10000000).to_bytes(4, "little") + bytes([0x90, 0x90])
        if i % 50 == 0:
            buf += bytes([0xE9]) + (i * 13 % 0x10000000).to_bytes(4, "little")
    return bytes(buf)


def fixture_xz_bcj_raw():
    return _bcj_sample()


def fixture_xz_bcj_bin():
    filters = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return lzma.compress(_bcj_sample(), format=lzma.FORMAT_XZ, filters=filters)


def fixture_xz_delta1():
    data = b"flag{xz_delta_one} " * 40
    filters = [{"id": lzma.FILTER_DELTA, "dist": 1}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return lzma.compress(data, format=lzma.FORMAT_XZ, filters=filters)


def fixture_xz_chain():
    data = _bcj_sample() + b"flag{xz_chain}"
    filters = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_DELTA, "dist": 4}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return lzma.compress(data, format=lzma.FORMAT_XZ, filters=filters)


def fixture_xz_sha256():
    data = b"flag{xz_sha256} " * 40
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_SHA256)


def fixture_xz_empty():
    return lzma.compress(b"", format=lzma.FORMAT_XZ)


def fixture_xz_arm_wrapped():
    data = b"flag{xz_arm_unsupported} " * 20
    filters = [{"id": lzma.FILTER_ARM}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return bytes(64) + lzma.compress(data, format=lzma.FORMAT_XZ, filters=filters)


def fixture_pdf_lzw():
    NL = bytes([10])
    payload = b"flag{pdf_lzw_stream}" + NL + b"padding " * 8
    enc = _lzw_encode(payload)
    head = b"%PDF-1.4" + NL
    obj1 = (b"1 0 obj" + NL + b"<< /Type /EmbeddedFile /Filter /LZWDecode /Length " + str(len(enc)).encode()
            + b" >>" + NL + b"stream" + NL + enc + NL + b"endstream" + NL + b"endobj" + NL)
    obj2 = b"2 0 obj" + NL + b"<< /Type /Catalog /Pages 3 0 R >>" + NL + b"endobj" + NL
    obj3 = b"3 0 obj" + NL + b"<< /Type /Pages /Kids [] /Count 0 >>" + NL + b"endobj" + NL
    return head + obj1 + obj2 + obj3 + b"trailer" + NL + b"<< /Root 2 0 R >>" + NL + b"%%EOF" + NL


def fixture_tiff_lzw():
    from PIL import Image
    im = Image.new("RGB", (16, 16), (0, 0, 0))
    im.putpixel((5, 5), (255, 0, 0))
    buf = io.BytesIO()
    im.save(buf, format="TIFF", compression="tiff_lzw")
    return buf.getvalue() + b"flag{tiff_tail}"


def fixture_tiff_packbits():
    from PIL import Image
    im = Image.new("RGB", (16, 16), (0, 0, 0))
    im.putpixel((5, 5), (255, 0, 0))
    buf = io.BytesIO()
    im.save(buf, format="TIFF", compression="packbits")
    return buf.getvalue()


def _tiff_save(im, **kw):
    buf = io.BytesIO()
    im.save(buf, format="TIFF", **kw)
    return buf.getvalue()


def fixture_tiff_deflate():
    from PIL import Image
    im = Image.new("RGB", (16, 16), (0, 0, 0))
    im.putpixel((5, 5), (255, 0, 0))
    return _tiff_save(im, compression="tiff_adobe_deflate")


def fixture_tiff_gray16():
    from PIL import Image
    im = Image.new("I;16", (16, 16))
    im.putpixel((5, 5), 0x1234)
    return _tiff_save(im, compression="raw")


def fixture_tiff_palette():
    from PIL import Image
    im = Image.new("P", (16, 16), 0)
    pal = [0, 0, 0] * 256
    pal[15:18] = [255, 0, 0]
    im.putpalette(pal)
    im.putpixel((5, 5), 5)
    return _tiff_save(im, compression="raw")


def fixture_tiff_pred2():
    from PIL import Image
    im = Image.new("RGB", (16, 16), (0, 0, 0))
    im.putpixel((5, 5), (255, 0, 0))
    return _tiff_save(im, compression="tiff_lzw", tiffinfo={317: 2})


def fixture_tiff_pal4():
    w = h = 16
    rows = []
    for y in range(h):
        row = bytearray(8)
        if y == 5:
            row[5 // 2] |= 5 if (5 & 1) else (5 << 4)
        rows.append(bytes(row))
    pixels = b"".join(rows)
    pixel_off = 144
    cmap_off = pixel_off + len(pixels)

    def ent(tag, typ, count, val):
        return struct.pack("<HHI", tag, typ, count) + val

    entries = [
        ent(256, 3, 1, struct.pack("<H", w) + bytes([0, 0])),
        ent(257, 3, 1, struct.pack("<H", h) + bytes([0, 0])),
        ent(258, 3, 1, struct.pack("<H", 4) + bytes([0, 0])),
        ent(259, 3, 1, struct.pack("<H", 1) + bytes([0, 0])),
        ent(262, 3, 1, struct.pack("<H", 3) + bytes([0, 0])),
        ent(273, 4, 1, struct.pack("<I", pixel_off)),
        ent(277, 3, 1, struct.pack("<H", 1) + bytes([0, 0])),
        ent(278, 3, 1, struct.pack("<H", h) + bytes([0, 0])),
        ent(279, 4, 1, struct.pack("<I", len(pixels))),
        ent(320, 3, 3 * 16, struct.pack("<I", cmap_off)),
    ]
    ifd = struct.pack("<H", len(entries)) + b"".join(entries) + struct.pack("<I", 0)
    body = b"II" + struct.pack("<H", 42) + struct.pack("<I", 8) + ifd
    body += bytes([0]) * (pixel_off - len(body)) + pixels
    cmap = [0] * 48
    cmap[5] = 65535
    body += b"".join(struct.pack("<H", v) for v in cmap)
    return body


def fixture_tiff_multistrip():
    from PIL import Image
    im = Image.new("RGB", (4, 40), (0, 0, 0))
    for y in range(40):
        im.putpixel((0, y), (y * 3 % 256, 0, 0))
    return _tiff_save(im, compression="raw", tiffinfo={278: 1})


def fixture_tiff_gray16_pred():
    from PIL import Image
    im = Image.new("I;16", (16, 16))
    im.putpixel((5, 5), 0x1234)
    return _tiff_save(im, compression="tiff_lzw", tiffinfo={317: 2})


def fixture_pcx_v3():
    w = h = 16
    hdr = bytearray(128)
    hdr[0], hdr[1], hdr[2], hdr[3] = 0x0A, 3, 1, 1
    hdr[8:10] = struct.pack("<H", w - 1)
    hdr[10:12] = struct.pack("<H", h - 1)
    hdr[12:14] = struct.pack("<H", 72)
    hdr[14:16] = struct.pack("<H", 72)
    hdr[16:19] = bytes([0, 0, 0])
    hdr[19:22] = bytes([255, 255, 255])
    hdr[65] = 1
    hdr[66:68] = struct.pack("<H", 2)
    hdr[68:70] = struct.pack("<H", 1)
    data = bytes([0xC1, 255, 0xC1, 0]) * h
    return bytes(hdr) + data


def fixture_pcx():
    w = h = 16
    hdr = bytearray(128)
    hdr[0], hdr[1], hdr[2], hdr[3] = 0x0A, 5, 1, 8
    hdr[8:10] = struct.pack("<H", w - 1)
    hdr[10:12] = struct.pack("<H", h - 1)
    hdr[12:14] = struct.pack("<H", 72)
    hdr[14:16] = struct.pack("<H", 72)
    hdr[65] = 1
    hdr[66:68] = struct.pack("<H", w)
    hdr[68:70] = struct.pack("<H", 1)
    data = bytearray()
    for y in range(h):
        if y == 5:
            row = bytearray(w)
            row[5] = 5
            data += row
        else:
            data += bytes([0xC0 | w, y])
    pal = bytearray(768)
    pal[15:18] = bytes([255, 0, 0])
    return bytes(hdr) + bytes(data) + bytes([0x0C]) + bytes(pal) + b"flag{pcx_tail}"


def fixture_java_class():
    cp = bytes([1]) + struct.pack(">H", len(b"flag{java_cp}")) + b"flag{java_cp}"
    cp += bytes([1]) + struct.pack(">H", 10) + b"SourceFile"
    body = struct.pack(">HHH", 0x0021, 0, 0) + struct.pack(">HHH", 0, 0, 0) + struct.pack(">H", 0)
    return bytes([0xCA, 0xFE, 0xBA, 0xBE]) + struct.pack(">HHH", 0, 52, 3) + cp + body


def _git_obj_header(typ, size):
    out = bytearray([(typ << 4) | (size & 0x0f)])
    size >>= 4
    while size:
        out[-1] |= 0x80
        out.append(size & 0x7f)
        size >>= 7
    return bytes(out)


def _git_enc_ofs(n):
    out = [n & 0x7f]
    n >>= 7
    while n:
        n -= 1
        out.append(0x80 | (n & 0x7f))
        n >>= 7
    return bytes(reversed(out))


def _git_base128(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _git_delta(base, result):
    # 只生成「整段复制 base + 插入余下部分」的 delta
    out = bytearray(_git_base128(len(base)) + _git_base128(len(result)))
    out.append(0x90)                      # copy，带 1 字节 size，offset 默认 0
    out.append(len(base) & 0xff)
    tail = result[len(base):]
    out.append(len(tail))
    out += tail
    return bytes(out)


def fixture_git_pack():
    blob = b"flag{git_pack_blob}\n"
    result = blob + b"flag{git_pack_delta}"
    commit = b"tree 0000000000000000000000000000000000000000\nauthor CTF <ctf@example.com>\n\nflag{git_pack_commit}\n"
    pack = bytearray(b"PACK" + struct.pack(">II", 2, 3))
    base_off = len(pack)
    pack += _git_obj_header(3, len(blob)) + zlib.compress(blob, 9)
    delta_off = len(pack)
    delta = _git_delta(blob, result)
    pack += _git_obj_header(6, len(delta)) + _git_enc_ofs(delta_off - base_off) + zlib.compress(delta, 9)
    pack += _git_obj_header(1, len(commit)) + zlib.compress(commit, 9)
    pack += hashlib.sha1(pack).digest()
    return bytes(pack)


def fixture_git_pack_ref():
    """REF_DELTA，而且基底排在 delta 后面：验证按 SHA-1 索引回填。"""
    blob = b"flag{git_ref_base}\n"
    result = blob + b"flag{git_ref_delta}"
    delta = _git_delta(blob, result)
    base_sha = hashlib.sha1(b"blob " + str(len(blob)).encode() + b"\x00" + blob).digest()
    pack = bytearray(b"PACK" + struct.pack(">II", 2, 2))
    pack += _git_obj_header(7, len(delta)) + base_sha + zlib.compress(delta, 9)
    pack += _git_obj_header(3, len(blob)) + zlib.compress(blob, 9)
    pack += hashlib.sha1(pack).digest()
    return bytes(pack)


def fixture_git_pack_ref_chain():
    """OFS_DELTA 的基底是一个 REF_DELTA，且 REF 的基底排在最后。"""
    blob = b"flag{git_ref_base}\n"
    mid = blob + b"flag{git_ref_mid}"
    result = mid + b"flag{ofs_after_ref}"
    d1 = _git_delta(blob, mid)
    d2 = _git_delta(mid, result)
    base_sha = hashlib.sha1(b"blob " + str(len(blob)).encode() + b"\x00" + blob).digest()
    pack = bytearray(b"PACK" + struct.pack(">II", 2, 3))
    ref_off = len(pack)
    pack += _git_obj_header(7, len(d1)) + base_sha + zlib.compress(d1, 9)
    ofs_off = len(pack)
    pack += _git_obj_header(6, len(d2)) + _git_enc_ofs(ofs_off - ref_off) + zlib.compress(d2, 9)
    pack += _git_obj_header(3, len(blob)) + zlib.compress(blob, 9)
    pack += hashlib.sha1(pack).digest()
    return bytes(pack)


def fixture_bzip2_two():
    import bz2
    return bz2.compress(b"flag{first_bz2}", 9) + bz2.compress(b"flag{second_bz2}", 9)


def fixture_zip_plain():
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        _zip_add(z, "flag.txt", b"flag{zip_entry}", zipfile.ZIP_STORED)
    return buf.getvalue()


# ---------- 音频 / pcap fixtures ----------
def _wav_chunk(tag, data):
    return tag + struct.pack("<I", len(data)) + data + (b"\x00" if len(data) & 1 else b"")


def make_wav(samples, channels=1, bits=16, rate=8000, pre_chunks=None, post_chunks=None):
    """samples 为交错采样值。"""
    if bits == 8:
        data = bytes(max(0, min(255, int(v))) for v in samples)
    elif bits == 16:
        data = b"".join(struct.pack("<h", max(-32768, min(32767, int(v)))) for v in samples)
    elif bits == 24:
        data = b"".join(struct.pack("<i", max(-8388608, min(8388607, int(v))))[:3] for v in samples)
    elif bits == 32:
        data = b"".join(struct.pack("<i", max(-2147483648, min(2147483647, int(v)))) for v in samples)
    else:
        raise ValueError("bits")
    block = channels * (bits // 8)
    fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * block, block, bits)
    chunks = list(pre_chunks or []) + [_wav_chunk(b"fmt ", fmt)]
    chunks.append(_wav_chunk(b"data", data))
    chunks += list(post_chunks or [])
    body = b"WAVE" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _embed_bits_lsb(vals, msg, channel=0, channels=1, offset=0):
    bits = "".join(f"{b:08b}" for b in msg)
    out = list(vals)
    for j, bit in enumerate(bits):
        i = offset + j
        idx = i * channels + channel
        out[idx] = (int(out[idx]) & ~1) | int(bit)
    return out


def fixture_ole():
    import struct
    S = 512
    payload = b"flag{ole_stream}" + b"\x00" * (4096 - len(b"flag{ole_stream}"))
    hdr = bytearray(512)
    hdr[0:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    struct.pack_into("<HH", hdr, 0x18, 0x003E, 3)
    struct.pack_into("<H", hdr, 0x1C, 0xFFFE)
    struct.pack_into("<HH", hdr, 0x1E, 9, 6)
    struct.pack_into("<I", hdr, 0x2C, 1)
    struct.pack_into("<I", hdr, 0x30, 1)
    struct.pack_into("<I", hdr, 0x38, 0x1000)
    struct.pack_into("<I", hdr, 0x3C, 0xFFFFFFFE)
    struct.pack_into("<I", hdr, 0x40, 0)
    struct.pack_into("<I", hdr, 0x44, 0xFFFFFFFE)
    struct.pack_into("<I", hdr, 0x48, 0)
    struct.pack_into("<I", hdr, 0x4C, 0)
    for i in range(1, 109):
        struct.pack_into("<I", hdr, 0x4C + i * 4, 0xFFFFFFFF)

    fat = [0xFFFFFFFD, 0xFFFFFFFE] + [i + 1 for i in range(2, 9)] + [0xFFFFFFFE] + [0xFFFFFFFF] * (128 - 10)
    fatbuf = b"".join(struct.pack("<I", x) for x in fat)

    def dirent(name, typ, child, start, size):
        e = bytearray(128)
        nb = name.encode("utf-16le") + b"\x00\x00"
        e[:len(nb)] = nb
        struct.pack_into("<H", e, 0x40, len(nb))
        e[0x42] = typ
        struct.pack_into("<I", e, 0x4C, child)
        struct.pack_into("<I", e, 0x74, start)
        struct.pack_into("<Q", e, 0x78, size)
        return bytes(e)

    d = dirent("Root Entry", 5, 1, 0, 0) + dirent("flag.txt", 2, 0xFFFFFFFF, 2, 4096) + bytes(256)
    return bytes(hdr) + fatbuf + d + payload


def fixture_lnk():
    import struct
    flags = 0x04 | 0x08 | 0x10 | 0x20 | 0x40
    hdr = struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000C000000000000046")
    hdr += struct.pack("<II", flags, 0x20)
    hdr += struct.pack("<QQQ", 0, 0, 0)
    hdr += struct.pack("<III", 1234, 0, 1)
    hdr += struct.pack("<HHII", 0, 0, 0, 0)

    def s16(s):
        return struct.pack("<H", len(s)) + s.encode("utf-16le")

    body = (s16("flag.lnk") + s16("..\\flag.exe") + s16("C:\\Temp")
            + s16("--flag flag{lnk_args}") + s16("shell32.dll"))
    return hdr + body + struct.pack("<I", 0)


def fixture_dtmf_wav():
    import math
    sr = 8000
    freqs = {
        "1": (697, 1209), "2": (697, 1336), "3": (697, 1477), "A": (697, 1633),
        "4": (770, 1209), "5": (770, 1336), "6": (770, 1477), "B": (770, 1633),
        "7": (852, 1209), "8": (852, 1336), "9": (852, 1477), "C": (852, 1633),
        "*": (941, 1209), "0": (941, 1336), "#": (941, 1477), "D": (941, 1633),
    }
    vals = []
    for d in "1800#*5":
        lo, hi = freqs[d]
        for i in range(int(sr * 0.06)):
            vals.append(int(8000 * (math.sin(2 * math.pi * lo * i / sr) + math.sin(2 * math.pi * hi * i / sr)) / 2))
        for i in range(int(sr * 0.04)):
            vals.append(0)
    return make_wav(vals, 1, 16, sr)


def fixture_wav_lsb():
    import math
    n = 1600
    vals = [int(7000 * math.sin(2 * math.pi * 440 * i / 8000)) for i in range(n)]
    vals = _embed_bits_lsb(vals, b"flag{wav_lsb}", 0, 1)
    return make_wav(vals, 1, 16, 8000)


def fixture_wav_extensible():
    import math
    n = 1200
    vals = [int(6000 * math.sin(2 * math.pi * 440 * i / 8000)) for i in range(n)]
    vals = _embed_bits_lsb(vals, b"flag{wav_extensible}", 0, 1)
    data = b"".join(struct.pack("<h", v) for v in vals)
    guid = bytes.fromhex("0100000000001000800000aa00389b71")
    fmt = (struct.pack("<HHIIHH", 0xfffe, 1, 8000, 16000, 2, 16)
           + struct.pack("<HHI", 22, 16, 4) + guid)
    body = b"WAVE" + _wav_chunk(b"fmt ", fmt) + _wav_chunk(b"data", data)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def fixture_wav_stereo_lsb():
    import math
    n = 1200
    vals = []
    for i in range(n):
        vals += [int(5000 * math.sin(2 * math.pi * 330 * i / 8000)),
                 int(5000 * math.sin(2 * math.pi * 550 * i / 8000))]
    vals = _embed_bits_lsb(vals, b"flag{wav_stereo}", 1, 2)
    return make_wav(vals, 2, 16, 8000)


def fixture_wav_trailer():
    import math
    vals = [int(3000 * math.sin(2 * math.pi * 440 * i / 8000)) for i in range(400)]
    return make_wav(vals, 1, 16, 8000) + b"flag{wav_trailer}"


def fixture_wav_info():
    def info_item(tag, text):
        return _wav_chunk(tag, text.encode("utf-8") + b"\x00")
    info = b"INFO" + info_item(b"INAM", "misc-dashouzi") + info_item(b"ICMT", "flag{wav_info}")
    return make_wav([0] * 400, 1, 16, 8000, pre_chunks=[_wav_chunk(b"LIST", info)])


def _tone(freq, dur, rate=8000, amp=0.72):
    import math
    return [int(32767 * amp * math.sin(2 * math.pi * freq * i / rate)) for i in range(int(dur * rate))]


def _silence(dur, rate=8000):
    return [0] * int(dur * rate)


def fixture_wav_morse():
    code = {"S": "...", "O": "---", "F": "..-.", "L": ".-..", "A": ".-", "G": "--.", "T": "-", "E": "."}
    unit = 0.06
    vals = _silence(0.12)
    text = "SOS"
    for ci, ch in enumerate(text):
        for ei, sym in enumerate(code[ch]):
            vals += _tone(800, unit * (1 if sym == "." else 3))
            vals += _silence(unit)
        vals += _silence(unit * 2)  # 再加 2 units，合计 3 units letter gap
    vals += _silence(0.15)
    return make_wav(vals, 1, 16, 8000)


def _synchsafe(n):
    return bytes([(n >> 21) & 0x7f, (n >> 14) & 0x7f, (n >> 7) & 0x7f, n & 0x7f])


def _id3_frame(fid, payload):
    return fid + struct.pack(">I", len(payload)) + b"\x00\x00" + payload


def fixture_mp3_id3():
    png = make_png(8, 8, gradient_rows(8, 8))
    frames = b"".join([
        _id3_frame(b"TIT2", b"\x03" + b"misc-dashouzi"),
        _id3_frame(b"TPE1", b"\x03" + b"Cola_CaO"),
        _id3_frame(b"TXXX", b"\x03" + b"comment\x00" + b"flag{id3_txxx}"),
        _id3_frame(b"COMM", b"\x03eng\x00flag{id3_comm}"),
        _id3_frame(b"APIC", b"\x00" + b"image/png\x00" + b"\x03" + b"cover\x00" + png),
    ])
    tag = b"ID3" + b"\x03\x00\x00" + _synchsafe(len(frames)) + frames
    audio = b"\xff\xfb\x90\x00" + b"\x00" * 200
    v1 = (b"TAG" + b"ID3v1 title".ljust(30, b"\x00") + b"artist".ljust(30, b"\x00")
          + b"album".ljust(30, b"\x00") + b"2026" + b"flag{id3v1}".ljust(30, b"\x00") + b"\x00")
    return tag + audio + v1


def _id3v22_frame(fid, payload):
    return fid + struct.pack(">I", len(payload))[1:] + payload


def fixture_mp3_id3v22():
    png = make_png(8, 8, gradient_rows(8, 8))
    frames = b"".join([
        _id3v22_frame(b"TT2", b"\x00flag{id3v22}"),
        _id3v22_frame(b"PIC", b"\x00PNG\x03cover\x00" + png),
    ])
    return b"ID3" + b"\x02\x00\x00" + _synchsafe(len(frames)) + frames


def fixture_mp3_v1():
    audio = b"\xff\xfb\x90\x00" + b"\x00" * 200
    v1 = (b"TAG" + b"title".ljust(30, b"\x00") + b"artist".ljust(30, b"\x00")
          + b"album".ljust(30, b"\x00") + b"2026" + b"flag{id3v1_only}".ljust(30, b"\x00") + b"\x00")
    return audio + v1


# ---------- pcap fixtures ----------
def _csum(data):
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def _ipv4(src, dst, proto, payload, ttl=64, ident=1):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0, ttl, proto, 0,
                      bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _eth_ipv4(src, dst, proto, payload, ttl=64, ident=1):
    ip = _ipv4(src, dst, proto, payload, ttl, ident)
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip


def _tcp(src, dst, sport, dport, seq, payload, ttl=64, ident=1, flags=0x18):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    return _eth_ipv4(src, dst, 6, tcp, ttl, ident)


def _udp(src, dst, sport, dport, payload, ttl=64, ident=1):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return _eth_ipv4(src, dst, 17, udp, ttl, ident)


def _dns_query(name):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def _pcap(packets, linktype=1):
    out = [struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)]
    for i, p in enumerate(packets):
        out.append(struct.pack("<IIII", 1700000000 + i, i * 1000, len(p), len(p)) + p)
    return b"".join(out)


def _pcap_be(packets, linktype=1):
    out = [struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)]
    for i, p in enumerate(packets):
        out.append(struct.pack(">IIII", 1700000000 + i, i * 1000, len(p), len(p)) + p)
    return b"".join(out)


def fixture_pcap_http():
    c, s = "10.0.0.1", "10.0.0.2"
    req = b"GET /flag HTTP/1.1\r\nHost: ctf.example\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nflag{pcap_http}\r\n"
    packets = [
        _tcp(c, s, 12345, 80, 1000, req, 64, 1),
        _tcp(s, c, 80, 12345, 5000, resp, 64, 2),
        _tcp(c, s, 12347, 80, 106, b"pcap_order}", 64, 3),
        _tcp(c, s, 12347, 80, 100, b"flag{", 64, 4),
        _udp(c, "8.8.8.8", 5353, 53, _dns_query("flag.example.com"), 64, 5),
        _tcp(c, s, 443, 443, 1, b"", 3, 6),
    ]
    return _pcap(packets) + b"flag{pcap_trailer}"


def _ng_block(btype, body):
    pad = (-len(body)) % 4
    body = body + b"\x00" * pad
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def _ng_block_be(btype, body):
    pad = (-len(body)) % 4
    body = body + b"\x00" * pad
    total = 12 + len(body)
    return struct.pack(">II", btype, total) + body + struct.pack(">I", total)


def fixture_pcapng():
    shb = _ng_block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    idb = _ng_block(1, struct.pack("<HHI", 1, 0, 65535))
    pkt = _udp("10.0.0.1", "10.0.0.2", 40000, 40001, b"flag{pcapng}")
    epb_body = struct.pack("<IIIII", 0, 1, 2, len(pkt), len(pkt)) + pkt
    epb = _ng_block(6, epb_body)
    return shb + idb + epb


def fixture_pcapng_spb():
    shb = _ng_block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    idb = _ng_block(1, struct.pack("<HHI", 1, 0, 65535))
    pkt = _udp("10.0.0.1", "10.0.0.2", 44000, 44001, b"flag{pcapng_spb}")
    spb = _ng_block(3, struct.pack("<I", len(pkt)) + pkt)
    return shb + idb + spb


def fixture_pcapng_be():
    shb = _ng_block_be(0x0A0D0D0A, b"\x1a\x2b\x3c\x4d" + struct.pack(">HHq", 1, 0, -1))
    idb = _ng_block_be(1, struct.pack(">HHI", 1, 0, 65535))
    pkt = _udp("10.0.0.1", "10.0.0.2", 42000, 42001, b"flag{pcapng_be}")
    epb = _ng_block_be(6, struct.pack(">IIIII", 0, 1, 2, len(pkt), len(pkt)) + pkt)
    return shb + idb + epb


def _eth_ipv6(src, dst, next_header, payload, hop=64):
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header, hop,
                      ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed) + payload
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x86\xdd" + ip6


def fixture_pcap_ipv6():
    udp = struct.pack("!HHHH", 41000, 41001, 8 + len(b"flag{pcap_ipv6}"), 0) + b"flag{pcap_ipv6}"
    return _pcap([_eth_ipv6("2001:db8::1", "2001:db8::2", 17, udp)])


def fixture_pcap_be():
    return _pcap_be([_udp("10.0.0.1", "10.0.0.2", 43000, 43001, b"flag{pcap_be}")])


# 版本 3 / 纠错 M 的二维码模块矩阵（内容 flag{qr_builtin}）。
# 直接写死矩阵，免得 build.py 依赖 qrcode 这个第三方库。
QR_MATRIX = [
    "11111110111010011001101111111",
    "10000010010011101110101000001",
    "10111010110100111011101011101",
    "10111010011010100010001011101",
    "10111010011011110111001011101",
    "10000010100000010001001000001",
    "11111110101010101010101111111",
    "00000000011110111011100000000",
    "10100011010001100110000100101",
    "11101000100111100110011101001",
    "00101010101010010001001110001",
    "01100001101011000100000111010",
    "00000010000001011101101100011",
    "01110000011110001000101100101",
    "01001011000011101110110010001",
    "11101000011110111011110011000",
    "00001011100001100110001100000",
    "00101000010001100110001100001",
    "11101010011110010001000010101",
    "00111100111101000100001101001",
    "11111011011011011101111110001",
    "00000000110110001000100010001",
    "11111110100101101111101011001",
    "10000010010100111011100011000",
    "10111010001111100110111110111",
    "10111010010110100110110111110",
    "10111010110010110000000010011",
    "10000010000110100100011011000",
    "11111110101011111101101111001",
]


def _qr_pixels(rot=0, box=4, border=4):
    """把矩阵渲染成 0/255 灰度像素（含静区），rot=1 时逆时针转 90°。"""
    n = len(QR_MATRIX)
    dim = n + border * 2
    grid = [[1] * dim for _ in range(dim)]
    for y in range(n):
        for x in range(n):
            grid[y + border][x + border] = 0 if QR_MATRIX[y][x] == "1" else 1
    px = [[255 * grid[y // box][x // box] for x in range(dim * box)] for y in range(dim * box)]
    if rot:
        px = [list(r) for r in zip(*px[::-1])]
    return px


def fixture_zip_descriptor():
    """数据描述符（bit 3）ZIP：Java/Go/流式写出的常见形态，本地头里 csize=0。"""
    data = b"flag{zip_descriptor}"
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    cdata = co.compress(data) + co.flush()
    crc = zlib.crc32(data) & 0xFFFFFFFF
    name = b"descriptor.txt"
    out = bytearray()
    out += b"PK" + struct.pack("<HHHHHIIIHH", 20, 0x0008, 8, 0, 0, 0, 0, 0, len(name), 0)
    out += name + cdata
    out += b"PK" + struct.pack("<III", crc, len(cdata), len(data))
    cd_off = len(out)
    out += b"PK" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0x0008, 8, 0, 0, crc, len(cdata), len(data), len(name), 0, 0, 0, 0, 0, 0)
    out += name
    cd_size = len(out) - cd_off
    out += b"PK" + struct.pack("<HHHHIIH", 0, 0, 1, 1, cd_size, cd_off, 0)
    return bytes(out)


def fixture_zip_comment():
    """EOCD 注释里藏 flag。"""
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        _zip_add(z, "a.txt", b"hello", zipfile.ZIP_STORED)
        z.comment = b"flag{zip_comment}"
    return buf.getvalue()


def fixture_zip_lzma():
    """method 14（LZMA）条目。"""
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_LZMA) as z:
        _zip_add(z, "lz.txt", b"flag{zip_lzma}", zipfile.ZIP_LZMA)
    return buf.getvalue()


# ---------- ZipCrypto fixtures（传统 PKWARE 加密；Python zipfile 只读不写，自己实现写入端） ----------
def _zc_update(keys, c):
    k0, k1, k2 = keys
    k0 = (zlib.crc32(bytes([c]), k0 ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
    k2 = (zlib.crc32(bytes([(k1 >> 24) & 0xFF]), k2 ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    return k0, k1, k2


def _zc_keys(password: bytes):
    keys = (0x12345678, 0x23456789, 0x34567890)
    for c in password:
        keys = _zc_update(keys, c)
    return keys


def _zc_encrypt(data: bytes, keys):
    out = bytearray(len(data))
    for i, c in enumerate(data):
        temp = (keys[2] | 2) & 0xFFFFFFFF
        k = ((temp * (temp ^ 1)) >> 8) & 0xFF
        keys = _zc_update(keys, c)
        out[i] = c ^ k
    return bytes(out)


def _zipcrypto_bytes(name: str, data: bytes, password: str, method: int = 0, descriptor: bool = False) -> bytes:
    """ZipCrypto 加密 ZIP（确定性头 11 字节 + 校验字节，方便测试比对）。"""
    crc = zlib.crc32(data) & 0xFFFFFFFF
    if method == 8:
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        comp = co.compress(data) + co.flush()
    else:
        comp = data
    dos_time, dos_date = 0x4A5B, 0x5A21
    check = ((dos_time >> 8) & 0xFF) if descriptor else ((crc >> 24) & 0xFF)
    hdr = bytes([(i * 37 + 11) & 0xFF for i in range(11)]) + bytes([check])
    enc = _zc_encrypt(hdr + comp, _zc_keys(password.encode("utf-8")))
    flags = 0x0001 | (0x0008 if descriptor else 0)
    nameb = name.encode("utf-8")
    local_crc = 0 if descriptor else crc
    local_csize = 0 if descriptor else len(enc)
    local_usize = 0 if descriptor else len(data)
    out = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, method, dos_time, dos_date,
                      local_crc, local_csize, local_usize, len(nameb), 0) + nameb + enc
    if descriptor:
        out += struct.pack("<IIII", 0x08074B50, crc, len(enc), len(data))
    cd_off = len(out)
    out += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags, method, dos_time, dos_date,
                       crc, len(enc), len(data), len(nameb), 0, 0, 0, 0, 0, 0) + nameb
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 46 + len(nameb), cd_off, 0)
    return out


def fixture_zipcrypto_stored():
    return _zipcrypto_bytes("flag.txt", b"flag{zipcrypto_stored}", "1234")


def fixture_zipcrypto_deflate():
    return _zipcrypto_bytes("secret.txt", b"flag{zipcrypto_deflate} " * 4, "ctf2026", method=8)


def fixture_zipcrypto_desc():
    return _zipcrypto_bytes("desc.txt", b"flag{zipcrypto_desc}", "9", method=8, descriptor=True)


def fixture_zip_pseudo():
    """伪加密：数据是明文，但本地头与中央目录都被置了加密标志 bit0。"""
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        _zip_add(z, "flag.txt", b"flag{zip_pseudo}", zipfile.ZIP_STORED)
    b = bytearray(buf.getvalue())
    b[6] |= 0x01
    cd = b.find(b"PK\x01\x02")
    b[cd + 8] |= 0x01
    return bytes(b)


# ---------- 逆向分析 fixtures（纯 Python 合成：PE32+ / ELF64 / Mach-O64 / UPX 特征） ----------
def _re_pe_code():
    """x64 代码：入口 → lea 字符串 → call [IAT] → call sub_1030 → mov eax,0x3c → ret。"""
    code = bytearray(b"\x90" * 0x40)
    code[0x00:0x01] = b"\x55"                      # push rbp
    code[0x01:0x04] = b"\x48\x89\xe5"              # mov rbp, rsp
    code[0x04:0x08] = b"\x48\x83\xec\x20"          # sub rsp, 0x20
    disp = 0x140002140 - (0x140001000 + 0x0f)      # lea rdi, [rip+disp] → "flag{re_pe_ok}"
    code[0x08:0x0f] = b"\x48\x8d\x3d" + struct.pack("<i", disp)
    disp = 0x1400020c0 - (0x140001000 + 0x15)      # call qword ptr [rip+disp] → IAT 槽
    code[0x0f:0x15] = b"\xff\x15" + struct.pack("<i", disp)
    rel = 0x140001030 - (0x140001000 + 0x1a)       # call 0x140001030
    code[0x15:0x1a] = b"\xe8" + struct.pack("<i", rel)
    code[0x1a:0x1f] = b"\xb8\x3c\x00\x00\x00"      # mov eax, 0x3c
    code[0x1f:0x25] = bytes.fromhex("4883c4205dc3")  # add rsp,0x20; pop rbp; ret
    code[0x30:0x37] = bytes.fromhex("4831c048ffc0c3")  # sub_1030 / re_export: xor rax,rax; inc rax; ret
    return bytes(code)


def _solver_check_code():
    """x64 逐字节查表校验循环：table[i] == input[i] + 0x15，循环上限 0x11（18 项）。"""
    table_va = 0x140002140
    code = bytearray()
    code += b"\x55"                                # push rbp
    code += b"\x48\x89\xe5"                        # mov rbp, rsp
    code += b"\x48\x83\xec\x40"                    # sub rsp, 0x40
    code += b"\xc7\x45\xfc\x00\x00\x00\x00"    # mov dword ptr [rbp-0x4], 0
    loop_off = len(code)
    code += b"\x8b\x45\xfc"                        # mov eax, dword ptr [rbp-0x4]
    code += b"\x48\x98"                            # cdqe
    code += b"\x0f\xb6\x44\x05\xd0"              # movzx eax, byte ptr [rbp+rax-0x30]
    code += b"\x0f\xbe\xc0"                        # movsx eax, al
    code += b"\x8d\x48\x15"                        # lea ecx, [rax+0x15]
    code += b"\x8b\x45\xfc"                        # mov eax, dword ptr [rbp-0x4]
    code += b"\x48\x98"                            # cdqe
    code += b"\x48\x8d\x14\x85\x00\x00\x00\x00"  # lea rdx, [rax*4+0]
    disp = table_va - (0x140001000 + len(code) + 7)
    code += b"\x48\x8d\x05" + struct.pack("<i", disp)  # lea rax, [rip+disp] → 表
    code += b"\x8b\x04\x02"                        # mov eax, dword ptr [rdx+rax]
    code += b"\x39\xc1"                            # cmp ecx, eax
    code += b"\x74\x00"                            # je next
    code += b"\x83\x45\xfc\x01"                  # add dword ptr [rbp-0x4], 1
    code += b"\x83\x7d\xfc\x11"                  # cmp dword ptr [rbp-0x4], 0x11
    code += b"\x7e" + struct.pack("<b", loop_off - (len(code) + 2))  # jle loop
    code += b"\xb8\x00\x00\x00\x00"              # mov eax, 0
    code += b"\x48\x83\xc4\x40"                    # add rsp, 0x40
    code += b"\x5d"                                # pop rbp
    code += b"\xc3"                                # ret
    return bytes(code)


_SOLVER_AES_B64 = "U2FsdGVkX18AESIzRFVmd6DqqWTAKmoyYOFEfOtUOUW7OwSgFjhcfYbG7pUoKic3"


def _re_pe_build(rename_upx=False, upx_magic=False, upx_prefix="UPX", check_loop=False):
    text = _solver_check_code() if check_loop else _re_pe_code()
    rdata = bytearray(0x200)

    def put(off, data):
        rdata[off:off + len(data)] = data

    # 导出目录（RVA 0x2000 → rdata 0x000）
    put(0x000, struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0x2050, 1, 1, 1, 0x2028, 0x202C, 0x2030))
    put(0x028, struct.pack("<I", 0x1030))          # AddressOfFunctions[0]
    put(0x02C, struct.pack("<I", 0x2040))          # AddressOfNames[0]
    put(0x030, struct.pack("<H", 0))               # AddressOfNameOrdinals[0]
    put(0x040, b"re_export\x00")
    put(0x050, b"re_pe.exe\x00")
    # 导入描述符（RVA 0x2080）
    put(0x080, struct.pack("<IIIII", 0x20E0, 0, 0, 0x2100, 0x20C0))
    put(0x0C0, struct.pack("<QQ", 0x2120, 0))       # IAT @ RVA 0x20C0
    put(0x0E0, struct.pack("<QQ", 0x2120, 0))       # ILT @ RVA 0x20E0
    put(0x100, b"KERNEL32.dll\x00")                 # RVA 0x2100
    put(0x120, struct.pack("<H", 0) + b"ExitProcess\x00")  # RVA 0x2120
    put(0x140, b"flag{re_pe_ok}\x00")               # RVA 0x2140
    if check_loop:
        flag = "flag{auto_loop_ok}"
        table = b"".join(struct.pack("<I", ord(ch) + 0x15) for ch in flag)
        put(0x140, table)                            # RVA 0x2140：18 个 dword
    if upx_magic:
        put(0x160, b"5.00\x00" + upx_prefix.encode() + b"!")  # RVA 0x2160
    assert len(text) <= 0x200 and len(rdata) == 0x200

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0x67676767, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    opt[2], opt[3] = 1, 0
    struct.pack_into("<I", opt, 4, 0x200)
    struct.pack_into("<I", opt, 8, 0x200)
    struct.pack_into("<I", opt, 16, 0x1000)         # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, 0x1000)         # BaseOfCode
    struct.pack_into("<Q", opt, 24, 0x140000000)    # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)         # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)          # FileAlignment
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", opt, 56, 0x3000)         # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)          # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)              # Subsystem = console
    struct.pack_into("<H", opt, 70, 0x8160)         # DllCharacteristics
    struct.pack_into("<Q", opt, 72, 0x100000)
    struct.pack_into("<Q", opt, 80, 0x1000)
    struct.pack_into("<Q", opt, 88, 0x100000)
    struct.pack_into("<Q", opt, 96, 0x1000)
    struct.pack_into("<I", opt, 108, 16)            # NumberOfRvaAndSizes

    def dd(i, rva, size):
        struct.pack_into("<II", opt, 112 + i * 8, rva, size)

    dd(0, 0x2000, 0x80)   # export
    dd(1, 0x2080, 0x28)   # import
    dd(12, 0x20C0, 0x10)  # IAT

    tname = (upx_prefix + "0").encode().ljust(8, b"\x00") if rename_upx else b".text\x00\x00\x00"
    rname = (upx_prefix + "1").encode().ljust(8, b"\x00") if rename_upx else b".rdata\x00\x00"
    text_vsize = max(0x40, (len(text) + 0x1f) & ~0x1f)
    secs = struct.pack("<8sIIIIIIHHI", tname, text_vsize, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    secs += struct.pack("<8sIIIIIIHHI", rname, 0x180, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)

    head = bytearray(0x200)
    head[0:0x80] = dos
    head[0x80:0x84] = b"PE\x00\x00"
    head[0x84:0x84 + len(coff)] = coff
    head[0x98:0x98 + 0xF0] = opt
    head[0x188:0x188 + len(secs)] = secs
    text_raw = text + b"\x90" * (0x200 - len(text))
    return bytes(head) + text_raw + bytes(rdata) + b"OVERLAY-DATA-re-ok"


def fixture_re_pe():
    return _re_pe_build()


def fixture_re_pe_upx():
    return _re_pe_build(rename_upx=True, upx_magic=True)


def fixture_re_pe_suspect():
    return _re_pe_build(rename_upx=True, upx_magic=False)


def fixture_re_pe_hzn():
    return _re_pe_build(rename_upx=True, upx_magic=True, upx_prefix="HZN")


def fixture_solver_check():
    return _re_pe_build(check_loop=True)


def fixture_solver_aes():
    return base64.b64decode(_SOLVER_AES_B64)


def _re_elf_bytes():
    TEXT_OFF, TEXT_VA, TEXT_SIZE = 0x1000, 0x401000, 0x40
    RODATA_OFF, RODATA_VA, RODATA_SIZE = 0x2000, 0x402000, 0x40
    DYNSTR_OFF, DYNSTR_VA, DYNSTR_SIZE = 0x3000, 0x403000, 0x10
    DYNSYM_OFF, DYNSYM_VA, DYNSYM_SIZE = 0x3020, 0x403020, 0x48
    SHSTRTAB_OFF = 0x3100
    SHOFF = 0x4000
    FILE_END = 0x4180

    code = bytearray(b"\x90" * TEXT_SIZE)
    code[0x00:0x04] = b"\x55\x48\x89\xe5"            # push rbp; mov rbp, rsp
    disp = RODATA_VA - (TEXT_VA + 0x0B)              # lea rdi, [rip+disp] → "flag{re_elf_ok}"
    code[0x04:0x0B] = b"\x48\x8d\x3d" + struct.pack("<i", disp)
    rel = TEXT_VA + 0x30 - (TEXT_VA + 0x10)          # call sub @ 0x401030
    code[0x0B:0x10] = b"\xe8" + struct.pack("<i", rel)
    code[0x10:0x15] = b"\xb8\x00\x00\x00\x00"        # mov eax, 0
    code[0x15:0x17] = b"\x5d\xc3"                    # pop rbp; ret
    code[0x30:0x34] = bytes.fromhex("4831c0c3")      # xor rax, rax; ret

    rodata = bytearray(b"\x00" * RODATA_SIZE)
    rodata[0:len(b"flag{re_elf_ok}\x00")] = b"flag{re_elf_ok}\x00"
    dynstr = b"\x00puts\x00main\x00"
    dynsym = b""
    dynsym += b"\x00" * 24
    dynsym += struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)                # puts: SHN_UNDEF
    dynsym += struct.pack("<IBBHQQ", 6, 0x12, 0, 1, TEXT_VA, 0x25)       # main: .text
    assert len(dynstr) <= DYNSTR_SIZE and len(dynsym) == DYNSYM_SIZE

    shstrtab = b"\x00.text\x00.rodata\x00.dynstr\x00.dynsym\x00.shstrtab\x00"
    n = lambda s: shstrtab.index(s.encode() + b"\x00")  # noqa: E731
    sh = b""
    sh += b"\x00" * 64
    sh += struct.pack("<IIQQQQIIQQ", n(".text"), 1, 0x6, TEXT_VA, TEXT_OFF, TEXT_SIZE, 0, 0, 16, 0)
    sh += struct.pack("<IIQQQQIIQQ", n(".rodata"), 1, 0x2, RODATA_VA, RODATA_OFF, RODATA_SIZE, 0, 0, 8, 0)
    sh += struct.pack("<IIQQQQIIQQ", n(".dynstr"), 3, 0x2, DYNSTR_VA, DYNSTR_OFF, DYNSTR_SIZE, 0, 0, 1, 0)
    sh += struct.pack("<IIQQQQIIQQ", n(".dynsym"), 11, 0x2, DYNSYM_VA, DYNSYM_OFF, DYNSYM_SIZE, 3, 1, 8, 24)
    sh += struct.pack("<IIQQQQIIQQ", n(".shstrtab"), 3, 0, 0, SHSTRTAB_OFF, len(shstrtab), 0, 0, 1, 0)
    assert len(sh) == 6 * 64

    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
                     2, 0x3E, 1, 0x401000, 0x40, SHOFF, 0,
                     64, 56, 1, 64, 6, 5)
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, 0x400000, 0x400000, FILE_END, FILE_END, 0x1000)

    out = bytearray(FILE_END)
    out[0:64] = ehdr
    out[0x40:0x40 + 56] = phdr
    out[TEXT_OFF:TEXT_OFF + TEXT_SIZE] = code
    out[RODATA_OFF:RODATA_OFF + RODATA_SIZE] = rodata
    out[DYNSTR_OFF:DYNSTR_OFF + len(dynstr)] = dynstr
    out[DYNSYM_OFF:DYNSYM_OFF + DYNSYM_SIZE] = dynsym
    out[SHSTRTAB_OFF:SHSTRTAB_OFF + len(shstrtab)] = shstrtab
    out[SHOFF:SHOFF + len(sh)] = sh
    return bytes(out) + b"ELF-OVERLAY-re-ok"


def fixture_re_elf():
    return _re_elf_bytes()


def _re_macho_bytes():
    TEXT_OFF, TEXT_VA = 0x1000, 0x100001000
    code = bytearray(b"\x90" * 0x40)
    code[0x00:0x04] = b"\x55\x48\x89\xe5"            # push rbp; mov rbp, rsp
    disp = 0x100001020 - (0x100001000 + 0x0B)         # lea rdi,[rip+disp] → 字符串
    code[0x04:0x0B] = b"\x48\x8d\x3d" + struct.pack("<i", disp)
    code[0x0B] = 0xC3                                 # ret
    code[0x20:0x20 + len(b"flag{re_macho_ok}\x00")] = b"flag{re_macho_ok}\x00"
    filesize = TEXT_OFF + 0x40

    seg = struct.pack("<II16sQQQQIIII", 0x19, 152, b"__TEXT".ljust(16, b"\x00"),
                      0x100000000, 0x2000, 0, filesize, 7, 5, 1, 0)
    sect = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
                      0x100001000, 0x40, TEXT_OFF, 4, 0, 0, 0x80000400, 0, 0, 0)
    assert len(seg) + len(sect) == 152
    lcmain = struct.pack("<IIQQ", 0x80000028, 24, TEXT_OFF, 0)
    sizeofcmds = len(seg) + len(sect) + len(lcmain)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 2, sizeofcmds, 0, 0)
    out = bytearray(filesize)
    out[0:32] = header
    out[32:32 + len(seg) + len(sect)] = seg + sect
    out[32 + len(seg) + len(sect):32 + sizeofcmds] = lcmain
    out[TEXT_OFF:TEXT_OFF + 0x40] = code
    return bytes(out)


def fixture_re_macho():
    return _re_macho_bytes()


def fixture_zw_text():
    """零宽字符隐写：U+200B=0 / U+200C=1，拼出 ASCII。"""
    msg = b"flag{zero_width}"
    bits = "".join(format(x, "08b") for x in msg)
    zw = "".join("​" if b == "0" else "‌" for b in bits)
    return ("零宽测试 " + zw + " 结束").encode("utf-8")


def _hid_key(ch):
    if "a" <= ch <= "z":
        return 0x04 + ord(ch) - 97, 0
    if "A" <= ch <= "Z":
        return 0x04 + ord(ch) - 65, 0x02
    if "1" <= ch <= "9":
        return 0x1E + ord(ch) - 49, 0
    if ch == "0":
        return 0x27, 0
    return {"{": (0x2F, 0x02), "}": (0x30, 0x02), "_": (0x2D, 0x02),
            "-": (0x2D, 0), " ": (0x2C, 0), ".": (0x37, 0)}.get(ch, (0, 0))


def fixture_pcap_usb():
    """linktype 220：16 字节 USB 头 + 8 字节 HID 键盘报文。"""
    packets = []
    for ch in "flag{usb_hid}":
        key, mod = _hid_key(ch)
        hdr = struct.pack("<QBBBBHBB", 0, 0x53, 1, 0x81, 1, 1, 0, 0)
        packets.append(hdr + bytes([mod, 0, key, 0, 0, 0, 0, 0]))
    return _pcap(packets, linktype=220)


def fixture_pcap_icmp():
    payload = b"flag{icmp_payload}"
    icmp = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + payload
    return _pcap([_eth_ipv4("10.0.0.1", "10.0.0.2", 1, icmp)])


_EAN_L = ["0001101", "0011001", "0010011", "0111101", "0100011",
          "0110001", "0101111", "0111011", "0110111", "0001011"]
_EAN_PARITY = ["000000", "001011", "001101", "001110", "010011",
               "011001", "011100", "010101", "010110", "011010"]


def fixture_barcode_ean13():
    """EAN-13 条码图（5901234123457）：验证扫描线 + 游程解码全链路。"""
    digits = "5901234123457"
    comp = ["".join("1" if c == "0" else "0" for c in w) for w in _EAN_L]
    G = [w[::-1] for w in comp]
    par = _EAN_PARITY[int(digits[0])]
    bits = "101"
    for i in range(6):
        bits += (G if par[i] == "1" else _EAN_L)[int(digits[1 + i])]
    bits += "01010"
    for i in range(6):
        bits += comp[int(digits[7 + i])]
    bits += "101"
    module, height, pad, quiet = 3, 60, 10, 30
    w = len(bits) * module + quiet * 2
    h = height + pad * 2
    rows = []
    for y in range(h):
        row = bytearray()
        for x in range(w):
            on = False
            if pad <= y < pad + height:
                mx = x - quiet
                if 0 <= mx < len(bits) * module:
                    on = bits[mx // module] == "1"
            v = 0 if on else 255
            row += bytes((v, v, v))
        rows.append(bytes(row))
    return make_png(w, h, rows)


def fixture_pcap_http_obj():
    """HTTP 对象：chunked 响应（PNG）+ multipart 上传。"""
    c, s = "10.0.0.1", "10.0.0.2"
    crlf = bytes((13, 10))
    png = make_png(2, 2, [bytes([255, 0, 0, 0, 255, 0]), bytes([0, 0, 255, 255, 255, 0])])
    half = len(png) // 2
    chunked = (("%x" % half).encode() + crlf + png[:half] + crlf
               + ("%x" % (len(png) - half)).encode() + crlf + png[half:] + crlf
               + b"0" + crlf + crlf)
    resp = (b"HTTP/1.1 200 OK" + crlf
            + b"Content-Type: image/png" + crlf
            + b'Content-Disposition: attachment; filename="got.png"' + crlf
            + b"Transfer-Encoding: chunked" + crlf + crlf + chunked)
    mp = (b"--BOUND" + crlf
          + b'Content-Disposition: form-data; name="file"; filename="up.txt"' + crlf
          + b"Content-Type: text/plain" + crlf + crlf
          + b"flag{http_multipart}" + crlf
          + b"--BOUND--" + crlf)
    req = (b"POST /upload HTTP/1.1" + crlf
           + b"Host: ctf.example" + crlf
           + b"Content-Type: multipart/form-data; boundary=BOUND" + crlf
           + b"Content-Length: " + str(len(mp)).encode() + crlf + crlf + mp)
    return _pcap([_tcp(c, s, 1111, 80, 1000, req), _tcp(s, c, 80, 1111, 2000, resp)])


def fixture_b64_png():
    """base64 编码的 PNG 藏在文本里：解出来不是文本，要当文件切出来。"""
    png = make_png(2, 2, [bytes([255, 0, 0, 0, 255, 0]), bytes([0, 0, 255, 255, 255, 0])])
    return ("hint: " + base64.b64encode(png).decode() + " :end" + chr(10)).encode()


def fixture_carve():
    """前面一段垃圾 + 一个完整 PNG：验证内嵌容器雕刻。"""
    png = make_png(2, 2, [bytes([255, 0, 0, 0, 255, 0]), bytes([0, 0, 255, 255, 255, 0])])
    return bytes(64) + png


def fixture_tar():
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        png = make_png(2, 2, [bytes([255, 0, 0, 0, 255, 0]), bytes([0, 0, 255, 255, 255, 0])])
        for nm, data in (("a.txt", b"flag{tar_member}"), ("b.bin", bytes(range(16))), ("inner.png", png)):
            info = tarfile.TarInfo(nm)
            info.size = len(data)
            info.mtime = 0
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def fixture_rar4():
    """手写一个 RAR4 stored 条目：验证头解析与提取。"""
    data = b"flag{rar_stored}"
    nm = b"flag.txt"
    body = struct.pack("<II", len(data), len(data)) + bytes([0]) + struct.pack("<II", 0, 0) \
        + bytes([20, 0x30]) + struct.pack("<H", len(nm)) + struct.pack("<I", 0) + nm
    head = struct.pack("<HBHH", 0, 0x74, 0, 7 + len(body)) + body
    end = struct.pack("<HBHH", 0, 0x7B, 0x4000, 7)
    return b"Rar!\x1a\x07\x00" + head + data + end


def _vint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


SEVEN_LZMA2_B64 = "N3q8ryccAAQIh3N4gwEAAAAAAAAVAAAAAAAAAGizNMbgBbcBCF0AMxsIR1hFaDQlen/FR+m8Bx9qKAzgPgGXc6/TY+0hGRco3UQh8L3nPdxvA00EDX8ySVdGzxUjVJ/r6/ds7hBqH6PylmcpiqIelmoqwurZ6fqTEjPjtGfQqbBxfhwbLo7zBZymXt8o6bKMaIFw8fvqy4X/A6K78ySCbdqUeI3TBboqUifXNSF5TjBP1c3SqfGI71jKcmDan40EoVVJahL5FHMSHX6kbKVThyk/GAzoOYWDYUgJ1ikcWnNANU+XIVqbm6DE+MxgrwiVM4VL/oTEtcE7d6VAOkCDs28LGYmrbOFbYXv0AYLxI5k4k3uTBXyUvBqwqxrqeLD8z4JhoEz+Nb1JHYVdrM/gAOAAegBrXQAAgTMHrg/VOCyVOcZm2o3z7dDuG8aA13xDxmuYFiv/T/EH5V0oHveusz2OHSEXbUv2PtBOLnwr6LBgBrlmVLRDZcYrMziutuRbKW9QGrVIm2GuLsDNwE7h/F5ZjXqeJaKGlxP2XQ1pVWsAAAAXBoEQAQlzAAcLAQABISEBGAx7AAA="
SEVEN_LZMA1_B64 = "N3q8ryccAARmxbe3hQEAAAAAAAAVAAAAAAAAAJP1by0AMxsIR1hFaDQlen/FR+m8Bx9qKAzgPgGXc6/TY+0hGRco3UQh8L3nPdxvA00EDX8ySVdGzxUjVJ/r6/ds7hBqH6PylmcpiqIelmoqwurZ6fqTEjPjtGfQqbBxfhwbLo7zBZymXt8o6bKMaIFw8fvqy4X/A6K78ySCbdqUeI3TBboqUifXNSF5TjBP1c3SqfGI71jKcmDan40EoVVJahL5FHMSHX6kbKVThyk/GAzoOYWDYUgJ1ikcWnNANU+XIVqbm6DE+MxgrwiVM4VL/oTEtcE7d6VAOkCDs28LGYmrbOFbYXv0AYLxI5k4k3uTBXyUvBqwqxrqeLD8z4JhoEz+Nb1JHYVeWHdL//+vPMqA4AB6AG5dAACBMweuD9U4Juj5xmbajhxhUxv9cidStW4NyT7dWZNQtxVi9CmYQPTPFsBkJxl8lSOKv9wL9PICN+ia3gjjZNA9ihN7VyyAGKTvhIt4BTYWOcC5lBJSKEnoaRQn57hdB+6LvcOq7tvN+7f/AAAAABcGgQ8BCXYABwsBAAEhIQEYDHsAAA=="
SEVEN_BCJ_B64 = "N3q8ryccAAS9W9QwXAkAAAAAAAAVAAAAAAAAAJ8YfATgN4MI9l0AdAE8GTi78Fh5pxY1s43yxtSzTEv4w62RK8SW1+PJgaaYWZLtDLFvANlxDwu8YNwu7JWZut+2TvDHIGRH1gfi20q2NmtSlr6iy0pRXDT6UXd4FN7gaOzd2vETgma35UDzIn/bKYWrxw6KxUP3DHmEOTxYoJd1vGkYs4Z2ZwsyC+u2sdql8P0+sW+C6+4ze8zFOBZ/LUiuKDXMUVSjLivoS2yzg0pQxRWuTC88U6zHjK6g8sHOCcrt5VQwuNR+v7q2khPDM3bdQkrz+vHZpBKw9moZntGnL/SRMmfswiBTeNBgOb2DIBUnh2tXHCudZJ3RIeV7A9j7Q5Be5QNvqMj0bjC7zQgKLGhYb++tDapHuFwSjL/1GXgD0zqeacom5mQfXwSB1y6cZ/ppjV1Kl/nonKcIbmDtWkjR7aXy7KyLIaQaJ/3lshIlDLLJSlXcQaYBQ1YpoTziJrCjgVLfBnXVhcgKn5IpixI+X/eMhO66LoPKRL1+CjnSAXVaOIvlNOL3ed/NmAe0f5Eo/8tqjP9SPF2NFYj+uB1fUS/tIM5KG/yfVK6regI3fdBZMfWBhl+QaceHsJLEPH0TqXJVCHv2r9KIKAAApffFdGfNWlV9xAOnIcBLns7uIqv5Fiz51wT6B2Qo403RY4/eCVzpd+psVRCk8lsib9nynj1ignr+fFjwGRPLJc1oEYY7SPf0yDkSa9Ip7Jdbq+IRtIzzkqLMHcCS3iSgaFkScVEuvvk7xgt9LtSyhxkOkr3emaUJTyGio46GVob0OXThtUIiJsPjzqqHOIVnWuG5eymbI6Bz04L5YQ+yUaC9kDewJDr1T6TJMr7NJ5cZXXtoNlOCJMFjtCSnzeG7K9+Ov//q5BoSODjGl2jlfYpQ2ZMThBUEQD9feNo3pAnvJ0Pv6nb0FlKaJ2X3AJXsWH4U0Ctvcq1p+KJdfpZch2MaVqXm01qU+L15W/SLYc4G26Uj+rZ0jHcYiNc9jFH+BaoogKmNElwSWoWzwD+h/BB95JFwHh/InO9AgZCxhkuz24UlqgKS6TnqLzhsiLCjXYuKTGOgTg14pPvTrzshM0wbJGKbUO88Sa0ZdzpCuOnsJLZkwV8BVXqxriMOxqujs9zh49QN5MYvBiKixBSRwxyb4wRv2FJdPW2FVKg2NsSO3e8/hpdlt+NynEtWbhyNScNhfASvilUvuQ8zmY9xpVarEiGnMAjJp9eD669M0h7aPtbJVS1IX7jTGFJcOpeDIzSif2lDm6TjswCsrwicrg24Nw3EkdybVAStjtFk3ZF4lGp++gbM8toFiIQnq+t1kn4mt9x0BhS8COn/q3TvuPPvlgzSK2paYnG7C6YL99dhchVoA4zBro6n3DyJ+dMA2xHlG9Et7eGXNrGW1HfxenFSu7EcjtXxHBJyfPF3+ZG9gCXAZw+FrvB0BR8/+MwoaHIl9NHjIRrfRFgdDu8R/rMRW9o2ywC42juYHRiIoKem1nUg0G2BLQpVL+1+n8/daCATeJUjBoeupPQuJw97dwmRxW1C7dsRJHwk/CWN/MvSEqNr2yEGnY9yvJ70V9IrBCyC0wngk5hsfsoG3NBVt6h3sQ3pObtpcZTE+8ogr6mnJ6QyBt1Gln09Vv4+eP8o3ZbTEIP8Ku4G7IR7iZ/8LWbK+IdqQEbQKNbgGNKK2s+FI7kjlMHNLFE+Pj7JNxy53aTKkn2RuIuGqWB5bgptZGJhig0lnyYzmzepk08qDhYLs67rhxXzZhDDqJORAfYaiMdw2hvMC1i+i+jgHHFRhhDutsCjuqXTkOlXG18CSUdf05hKh6r4u7Y7QkSY5sGn0lvrB3LMPqEmZkFpV8+759FPXTOUQNVZjo2GMgvgsFA4DVQJ9Exy81R/WS9q397GY/c3mbTQOjJc/PjHpZew4z/EOJcBD3gYl2qoPr2xvajPRv7gtVE4yqMd5RO3n4W2E7wUJZFjIw32/n4lTFsZRvQ78q9ZH9T9qmydydu5ehZTa7Y5sq328yrdGwYwvhd+lbX4yST6uueU0o7hSS8Lb+Vqg7nCAuiQTfWsKDxjQMM99YRsB4Wva2KJ5wb+rC9rjLZL7arm8zuoktrWPeB18EWHjhcbmIU9kCe/0L8YN9tDFB558ZcbpORtN0gEcE1si2pEDqzPDvsAKUIdeCOEhYmdJ3NzypawvBIB76PAAjlbngZNFTcDpsopg4EvHIZjc+SqiMdGYQyNaF+By/XyJW3iDilqR/RDr7o3kpp0/XRLK6YcPUQUGU1cZQfrfuT2yBp9ZhPDDNr3F6o+fMKa76bGmIvxcWTfuYAr8cpCEZOinNCn+I7ssZdvSHiPH7IjkIf28NOBsStXRR2wzX7vZlNACQnD4qHs50E+8fj1nYoxCjyvWFBeCWqHQj3c+VFPXHC8MP8aaavPGayK2G4knBGQzg9Ji5YcDHrGSdfrT4oyqa1UGzKsuHagWCdWOtRjT6FTG0qx88MnEypvMM0HCtuWicgOUu9BYlTLtp5ASPyGmkbaxhSlsYZO1SX7kpkusOo2J6sNTGwB/PA6nT0ueidFvaeprJwdX9QomEyPBFQ9e/GVU802lBTjK+yFp/Fg7Gz8UaUP1f5p+feVjQl1jsDUjqW6XLty+VK7Y9qXLvSw+XolXYDgvSQpmdk9scRT6Yn4z6YkTAssOOV1J1Oz8Q94s4DxksxPzGx+ojhagaUVl5nv8nevkd7ith+O7Z9/f72x6+1mrozYlOFnXCZX1G9kchLEpUghgxM9wA7rQ8vxaKe1rwDy4PzFdGjUvuoFa9VeKaLR+9jhnWko/41V1OHqdYm9e/7OE8fgk72XB2tJKAfIr/6QtptE+nFbpVQB+nLBnMzG99xTAk7me9Z72/1P8Kogemc7Xrl6nRx1HgmBXHOG+u/hB+HdwYlHwO0D2nVmfnUtEulPPsP4c8cEwdurMA2NBbr6CmIsAz1WYWGrJdfWw5GEBfHQnSvQ6bnNoa2oB1LjxTcTTqLqtPqog5Nr+aRP/wAWqmsnpysyIa0eymxC+6gtJIcUO9il8DQyASRw0+CqaPLpSY4ErLTlcwAA4ABaAFZdAACBMweuD9WKdjp3JUUoKT4CLO7/IDuAmlPbgDJ2w5W6jstblJV4lB6ht+I4L6pwwU6OHbqffulXe+blwFsR53Gjpr4fhthChruO588pFm1V7oZHAAAAABcGiP4BCV4ABwsBAAEhIQEYDFsAAA=="
SEVEN_DELTA_B64 = "N3q8ryccAAT4rO3qfAAAAAAAAAAUAAAAAAAAAMhzkFzgARcAHV0AMxsIR1hFaDUuGTrAdY1QPa3zS1Cd/BVlshJkoAAA4ABSAE9dAACBMweuD9BaW3yfORCcbftpdvnMqEHRcak5SERo0ggqXdljCnN0xQmyTISLuyHB/VHw3lllglk3P1fP42rfdEekUL3dV96Fz8juqyaqAAAAFwYlAQlXAAcLAQABISEBGAxTAAA="
SEVEN_TREE_B64 = "N3q8ryccAASeAmrDowAAAAAAAAAWAAAAAAAAAMGTdczgABkAFV0AMxsIR1hHVyfAUUKWPtoOoH8yIAAAAOAA6gB+XQAAgTMHrg/P2W+8D+vqnL8M3XsjOxwicM7Oo85TopWV5dl64p7zx4yo/FLqN2KgnpfLN2SMeqIwXzr0RY0wLVtQwtGC8UyiiZLDYuPCP/a7szORWHJbd43kjuuDkNn6A0ugKUvckSebvw+pNbpZQVYLT00aGZFTt9PD6hpzAAAAFwYdAQmAhgAHCwEAASEhARgMgOsAAA=="
SEVEN_HDRENC_B64 = "N3q8ryccAASjPNpFoAAAAAAAAAAoAAAAAAAAAAzerz6XJmPPFK74D9lYVSOiGTBuz2E6SIv97k/j6h0pPvMuvVNg8bPsyphaqFO/M/2VOCGAOleupSox63eV1aWobhonLIYssILvOYGVcvP4IpMKh9WkABsS7LnYFvVRCSLdzKjbhx94a+36bSWZ7IjgWoTSUXmcru0eKtbkv9jAg4ZX7e72PFL2DVOxjXtfWD2gBM4V4s63sQrypHFLOEniJFGIFwYwAQlwAAcLAQABJAbxBwESUw+oy4yOziwxMZkCjNKWHbgqDGkAAA=="


def _seven_data(b64, size):
    """py7zr 生成后内嵌；构建时至少验证签名与长度，避免常量悄悄损坏。"""
    data = base64.b64decode(b64)
    assert data[:6] == b"7z\xbc\xaf'\x1c" and len(data) == size, "7z fixture 损坏"
    return data


def fixture_7z():
    """真实 7z（py7zr：LZMA2 + 压缩头），验证成员解压。"""
    return _seven_data(SEVEN_LZMA2_B64, 440)


def fixture_7z_lzma1():
    return _seven_data(SEVEN_LZMA1_B64, 442)


def fixture_7z_bcj():
    return _seven_data(SEVEN_BCJ_B64, 2449)


def fixture_7z_delta():
    return _seven_data(SEVEN_DELTA_B64, 176)


def fixture_7z_tree():
    return _seven_data(SEVEN_TREE_B64, 217)


def fixture_7z_hdrenc():
    return _seven_data(SEVEN_HDRENC_B64, 232)


def fixture_mp3_frames():
    """MPEG1 Layer III 帧，private 位里藏一段 flag。"""
    msg = b"flag{mp3bits}"
    bits = "".join(format(x, "08b") for x in msg)
    out = bytearray()
    for i, bit in enumerate(bits):
        # FF FB 90/91 C0：MPEG1 LayerIII 128kbps 44100Hz 单声道
        hdr = bytes([0xFF, 0xFB, 0x90 | (1 if bit == "1" else 0), 0xC0])
        out += hdr + bytes(417 - 4)
    return bytes(out)


def fixture_pdf():
    payload = b"flag{pdf_embedded}"
    flate = zlib.compress(payload, 9)
    rgb = zlib.compress(bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0]), 9)
    js = b'app.alert("flag{pdf_js}")'
    parts = [b"%PDF-1.4\n"]
    parts.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    parts.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    parts.append(b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >> endobj\n")
    parts.append(b"4 0 obj << /Type /EmbeddedFile /Length " + str(len(flate)).encode() + b" /Filter /FlateDecode >>\nstream\n" + flate + b"\nendstream\nendobj\n")
    parts.append(b"5 0 obj << /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length " + str(len(rgb)).encode() + b" /Filter /FlateDecode >>\nstream\n" + rgb + b"\nendstream\nendobj\n")
    parts.append(b"6 0 obj << /S /JavaScript /JS (" + js + b") >> endobj\n")
    parts.append(b"trailer << /Root 1 0 R >>\n%%EOF\n")
    return b"".join(parts)


def fixture_cut_png():
    """PNG 被削掉第一个字节：魔数残缺，用来验文件头修复。"""
    return fixture_text_chunk()[1:]


def fixture_qr(rot=0):
    px = _qr_pixels(rot)
    rows = [bytes(v for p in row for v in (p, p, p)) for row in px]
    return make_png(len(px[0]), len(px), rows)


def fixture_qr_rot():
    return fixture_qr(1)


def _lzma_unknown(payload):
    """声明长度字段改为全 0xFF（未知），用于 64KB 探针回归（0e82023）。"""
    comp = lzma.compress(payload, format=lzma.FORMAT_ALONE)
    return comp[:5] + b"\xff" * 8 + comp[13:]


def fixture_lzma_unknown_binary():
    return _lzma_unknown(bytes(range(32)) * 4096)   # 128KB 非文本输出


def fixture_lzma_unknown_text():
    return _lzma_unknown(b"flag{lzma_probe_full_decode}\n" * 3000)


# ---------- RSA PEM fixtures（纯 stdlib 的极简 DER 编码） ----------
RSA_FIX_P, RSA_FIX_Q, RSA_FIX_E = 1000000007, 1000000009, 65537


def _rsa_fix_params():
    p, q, e = RSA_FIX_P, RSA_FIX_Q, RSA_FIX_E
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    return p, q, e, n, d, d % (p - 1), d % (q - 1), pow(q, -1, p)


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag, content):
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(x):
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return _der_tlv(0x02, b)


def _der_seq(*items):
    return _der_tlv(0x30, b''.join(items))


def _pem_wrap(label, der):
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ('-----BEGIN %s-----\n' % label + '\n'.join(lines) + '\n-----END %s-----\n' % label).encode()


_RSA_ALG_ID = _der_seq(_der_tlv(0x06, bytes([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])), _der_tlv(0x05, b''))


def _rsa_pkcs1_private_der():
    p, q, e, n, d, dp, dq, qinv = _rsa_fix_params()
    return _der_seq(_der_int(0), _der_int(n), _der_int(e), _der_int(d),
                    _der_int(p), _der_int(q), _der_int(dp), _der_int(dq), _der_int(qinv))


def _rsa_pkcs1_public_der():
    p, q, e, n, d, dp, dq, qinv = _rsa_fix_params()
    return _der_seq(_der_int(n), _der_int(e))


def fixture_rsa_pkcs1_private():
    return _pem_wrap('RSA PRIVATE KEY', _rsa_pkcs1_private_der())


def fixture_rsa_pkcs1_public():
    return _pem_wrap('RSA PUBLIC KEY', _rsa_pkcs1_public_der())


def fixture_rsa_spki_public():
    return _pem_wrap('PUBLIC KEY', _der_seq(_RSA_ALG_ID, _der_tlv(0x03, b'\x00' + _rsa_pkcs1_public_der())))


def fixture_rsa_pkcs8_private():
    return _pem_wrap('PRIVATE KEY', _der_seq(_der_int(0), _RSA_ALG_ID, _der_tlv(0x04, _rsa_pkcs1_private_der())))


FIXTURES = [
    ("second_stream.png", fixture_second_stream, ["第二条 zlib 流", "flag{second_stream_lsb}"]),
    ("bad_crc_height.png", fixture_bad_crc_height, ["IHDR 宽高可能被改过"]),
    ("height_extra.png", fixture_height_extra, ["数据比 IHDR 声明的多"]),
    ("crc_fixed_height.png", fixture_crc_fixed_height, ["IDAT 实际行数对应其它尺寸"]),
    ("bmp_gap.bmp", fixture_bmp_gap, ["调色板与像素数组之间有夹缝", "flag{bmp_gap}"]),
    ("bmp_bad_colors.bmp", fixture_bmp_bad_colors, ["调色板声明数量异常"]),
    ("bmp_4bit_lsb.bmp", fixture_bmp_4bit_lsb, ["flag{bmp_4bit}"]),
    ("bmp_1bit_lsb.bmp", fixture_bmp_1bit_lsb, ["flag{bmp_1bit}"]),
    ("exif_xp.jpg", fixture_jpeg_exif, ["XPComment", "JPEG EOI 之后还有数据", "flag{jpeg_trailer}"]),
    ("jpeg_multi_exif.jpg", fixture_jpeg_multi_exif, ["发现 2 块 EXIF", "XPKeywords"]),
    ("jpeg_xmp.jpg", fixture_jpeg_xmp, ["APP1 段里的可疑字符串", "flag{xmp}"]),
    ("ico_lsb.ico", fixture_ico_lsb, ["ICO 含", "flag{ico_lsb}"]),
    ("svg_embedded.svg", fixture_svg_embedded, ["SVG 内嵌", "flag{svg_lsb}"]),
    ("text_chunk.png", fixture_text_chunk, ["tEXt 文本块", "flag{text_chunk}"]),
    ("unused_data.png", fixture_unused_data, ["未消费数据", "flag{unused_data}"]),
    ("lzma_rest.png", fixture_lzma_rest, ["LZMA 流"]),
    ("ztxt.png", fixture_ztxt, ["zTXt 文本块", "flag{ztxt}"]),
    ("itxt.png", fixture_itxt, ["iTXt 文本块", "flag{itxt}"]),
    ("padded_stream.png", fixture_padded_stream, ["第二条 zlib 流", "垫层", "flag{padded_stream}"]),
    ("gif_trailer.gif", fixture_gif_trailer, ["GIF 结束符", "flag{gif_trailer}"]),
    ("gif_comment.gif", fixture_gif_comment, ["GIF Comment Extension", "flag{gif_comment}"]),
    ("gif_lzw.gif", fixture_gif_lzw, ["第 1 帧可解码", "flag{gif_lzw}"]),
    ("gif_interlaced.gif", fixture_gif_interlaced, ["隔行", "flag{gif_interlace}"]),
    ("zip_plain.zip", fixture_zip_plain, ["ZIP 条目", "flag{zip_entry}"]),
    ("bzip2_text.bz2", fixture_bzip2, ["bzip2 解压", "flag{bzip2_layers}"]),
    ("layered.psd", fixture_psd, ["PSD 16 × 16", "隐藏图层", "flag{psd_hidden_layer}", "flag{psd_tail}"]),
    ("rows.db", fixture_sqlite_rows, ["逐行扫描", "flag{sqlite_row_data}", "flag{sqlite_overflow}"]),
    ("utf16.db", fixture_sqlite_utf16, ["UTF-16le", "flag{sqlite_utf16}"]),
    ("git_blob.obj", fixture_git_blob, ["Git blob 对象", "flag{git_loose_blob}"]),
    ("repo.pack", fixture_git_pack, ["Git packfile", "flag{git_pack_blob}", "flag{git_pack_delta}", "flag{git_pack_commit}"]),
    ("ref.pack", fixture_git_pack_ref, ["Git packfile", "flag{git_ref_base}", "flag{git_ref_delta}"]),
    ("refchain.pack", fixture_git_pack_ref_chain, ["Git packfile", "flag{git_ref_mid}", "flag{ofs_after_ref}"]),
    ("tagged.flac", fixture_flac, ["FLAC 44100 Hz", "Vorbis 注释", "PADDING 块里有", "内嵌图片", "flag{flac_vorbis}", "flag{flac_padding}", "flag{flac_app}"]),
    ("unicode_tag.txt", fixture_unicode_tag, ["Unicode Tag 隐写", "flag{unicode_tag_stego}", "变体选择符隐写", "flag{vs_stego}"]),
    ("flagdisk.iso", fixture_iso, ["ISO9660", "FLAGDISK", "flag{iso9660_file}", "flag{iso_tail}"]),
    ("clip.mp4", fixture_mp4, ["MP4 ftyp", "flag{mp4_meta}", "flag{mp4_comment}", "flag{mp4_free}", "flag{mp4_tail}"]),
    ("Hello.class", fixture_java_class, ["Java class", "flag{java_cp}"]),
    ("tiny.pcx", fixture_pcx, ["PCX 16 × 16", "flag{pcx_tail}"]),
    ("v3.pcx", fixture_pcx_v3, ["PCX 16 × 16"]),
    ("lzw.tif", fixture_tiff_lzw, ["TIFF", "LZW", "flag{tiff_tail}"]),
    ("packbits.tif", fixture_tiff_packbits, ["TIFF", "PackBits"]),
    ("lzw.pdf", fixture_pdf_lzw, ["PDF 内嵌文件", "flag{pdf_lzw_stream}"]),
    ("text.xz", fixture_xz_text, ["XZ 解压", "flag{xz_stream}"]),
    ("tail.xz", fixture_xz_tail, ["XZ 解压", "flag{xz_body}", "XZ 流之后还有"]),
    ("hello.macho", fixture_macho, ["Mach-O", "flag{macho_section}", "flag{macho_tail}", "__text"]),
    ("multi.xz", fixture_xz_multiblock, ["XZ 解压", "flag{xz_block_two}"]),
    ("concat.xz", fixture_xz_concat, ["XZ 解压", "flag{xz_first}", "flag{xz_second}"]),
    ("crc32.xz", fixture_xz_crc32, ["XZ 解压", "flag{xz_crc32}"]),
    ("delta.xz", fixture_xz_delta, ["XZ 解压", "flag{xz_delta_filter}"]),
    ("bcj.xz", fixture_xz_bcj, ["XZ 解压", "flag{xz_bcj_unsupported}"]),
    ("bcj_raw.bin", fixture_xz_bcj_raw, []),
    ("bcj_bin.xz", fixture_xz_bcj_bin, ["XZ 解压"]),
    ("delta1.xz", fixture_xz_delta1, ["XZ 解压", "flag{xz_delta_one}"]),
    ("chain.xz", fixture_xz_chain, ["XZ 解压", "flag{xz_chain}"]),
    ("sha.xz", fixture_xz_sha256, ["XZ 解压", "flag{xz_sha256}"]),
    ("empty.xz", fixture_xz_empty, []),
    ("arm_wrapped.bin", fixture_xz_arm_wrapped, ["内嵌 XZ"]),
    ("bss.macho", fixture_macho_bss, ["Mach-O", "flag{macho_bss_tail}", "__bss"]),
    ("be64.macho", fixture_macho_be64, ["Mach-O", "flag{macho_be64_tail}", "__text"]),
    ("fat64.macho", fixture_macho_fat64, ["Mach-O fat"]),
    ("deflate.tif", fixture_tiff_deflate, ["TIFF", "Deflate"]),
    ("gray16.tif", fixture_tiff_gray16, ["TIFF", "16 位"]),
    ("palette.tif", fixture_tiff_palette, ["TIFF", "像素"]),
    ("pred2.tif", fixture_tiff_pred2, ["TIFF", "predictor 2"]),
    ("pal4.tif", fixture_tiff_pal4, ["TIFF", "像素"]),
    ("multistrip.tif", fixture_tiff_multistrip, ["TIFF", "像素"]),
    ("g16pred.tif", fixture_tiff_gray16_pred, ["TIFF", "predictor 2"]),
    ("bzip2_two_streams.bz2", fixture_bzip2_two, ["bzip2", "flag{second_bz2}"]),
    ("tga_truecolor.tga", fixture_tga, ["TGA", "16 × 16"]),
    ("tga_rle.tga", fixture_tga_rle, ["TGA", "RLE"]),
    ("palette.png", fixture_palette_png, []),
    ("plte_unused.png", fixture_plte_unused, ["未使用颜色", "flag{plte_unused}"]),
    ("apng_lsb.png", fixture_apng_lsb, ["APNG 动画", "flag{apng_lsb}"]),
    ("tiff_tag.tif", fixture_tiff_tag, ["TIFF", "flag{tiff_tag}"]),
    ("apng_palette.png", fixture_apng_palette, ["APNG 动画", "flag{apng_pal}"]),
    ("apng_subframe.png", fixture_apng_subframe, ["APNG 第 1 帧可解码：16x16", "flag{apng_sub}"]),
    ("webp_exif.webp", fixture_webp_exif, ["WebP EXIF", "flag{webp_exif}"]),
    ("gray16.png", fixture_gray16_png, []),
    ("gray4_padding.png", fixture_gray4_padding, []),
    ("two_idat_streams.png", fixture_two_idat_streams, ["第 2 个 IDAT 是独立 zlib 流"]),
    ("adam7_lsb.png", fixture_adam7_lsb, ["Adam7 隔行", "flag{adam7_lsb}"]),
    ("adam7_rgba.png", fixture_adam7_rgba, ["Adam7 隔行", "flag{adam7_rgba}"]),
    ("svg_comment.svg", fixture_svg_comment, ["SVG 内嵌", "flag{svg_comment}"]),
    ("deep_lsb.png", fixture_deep_lsb, []),
    ("gray16_hi.png", fixture_gray16_hi, ["flag{gray16_hi}"]),
    ("zip_two_streams.zip", fixture_zip_two_streams, ["flag{entry_one}", "flag{entry_two}"]),
    ("zip_deflated.zip", fixture_zip_deflated, ["ZIP 条目", "flag{zip_deflated}"]),
    ("iend_trailer.png", fixture_iend_trailer, ["IEND 之后还有数据", "flag{iend_trailer}"]),
    ("nested_png.png", fixture_nested_png, []),
    ("wav_lsb.wav", fixture_wav_lsb, ["音频 LSB 候选", "flag{wav_lsb}"]),
    ("dtmf.wav", fixture_dtmf_wav, ["DTMF", "1800#*5"]),
    ("link.lnk", fixture_lnk, ["LNK", "flag{lnk_args}"]),
    ("compound.doc", fixture_ole, ["OLE", "flag{ole_stream}"]),
    ("wav_extensible.wav", fixture_wav_extensible, ["WAVE_FORMAT_EXTENSIBLE", "flag{wav_extensible}"]),
    ("wav_stereo_lsb.wav", fixture_wav_stereo_lsb, ["音频 LSB 候选", "flag{wav_stereo}"]),
    ("wav_trailer.wav", fixture_wav_trailer, ["RIFF 结束之后还有数据", "flag{wav_trailer}"]),
    ("wav_info.wav", fixture_wav_info, ["WAV 元数据文本", "flag{wav_info}"]),
    ("wav_morse.wav", fixture_wav_morse, ["Morse 解码", "SOS"]),
    ("mp3_id3.mp3", fixture_mp3_id3, ["ID3v2.3 标签", "flag{id3_txxx}", "ID3 APIC", "flag{id3v1}"]),
    ("mp3_id3v22.mp3", fixture_mp3_id3v22, ["ID3v2.2 标签", "flag{id3v22}", "ID3 APIC"]),
    ("mp3_id3v1.mp3", fixture_mp3_v1, ["ID3v1 标签", "flag{id3v1_only}"]),
    ("pcap_http.pcap", fixture_pcap_http, ["HTTP", "flag{pcap_http}", "flag{pcap_order}", "DNS 查询", "TTL 异常", "pcap 结束之后还有数据", "flag{pcap_trailer}"]),
    ("pcap_ng.pcapng", fixture_pcapng, ["PCAPNG", "flag{pcapng}"]),
    ("pcap_ng_spb.pcapng", fixture_pcapng_spb, ["flag{pcapng_spb}"]),
    ("pcap_ng_be.pcapng", fixture_pcapng_be, ["flag{pcapng_be}"]),
    ("pcap_ipv6.pcap", fixture_pcap_ipv6, ["flag{pcap_ipv6}"]),
    ("pcap_be.pcap", fixture_pcap_be, ["flag{pcap_be}"]),
    ("cut_png.png", fixture_cut_png, ["文件头疑似被削"]),
    ("tar_members.tar", fixture_tar, ["TAR", "flag{tar_member}"]),
    ("pcap_usb.pcap", fixture_pcap_usb, ["USB HID", "flag{usb_hid}"]),
    ("pcap_icmp.pcap", fixture_pcap_icmp, ["flag{icmp_payload}"]),
    ("pcap_http_obj.pcap", fixture_pcap_http_obj, ["HTTP 对象", "flag{http_multipart}"]),
    ("barcode_ean13.png", fixture_barcode_ean13, ["EAN-13", "5901234123457"]),
    ("b64_png.txt", fixture_b64_png, ["base64 解出 PNG"]),
    ("carve_embedded.bin", fixture_carve, ["内嵌 PNG"]),
    ("rar4_stored.rar", fixture_rar4, ["RAR", "flag{rar_stored}"]),
    ("seven_plain.7z", fixture_7z, ["7Z", "flag.txt", "flag{7z_lzma2_member}"]),
    ("seven_lzma1.7z", fixture_7z_lzma1, ["7Z", "flag{7z_lzma2_member}"]),
    ("seven_bcj.7z", fixture_7z_bcj, ["7Z", "flag{7z_bcj}"]),
    ("seven_tree.7z", fixture_7z_tree, ["7Z", "flag{tree_a}", "flag{tree_b}"]),
    ("seven_delta.7z", fixture_7z_delta, ["7Z", "flag{7z_delta}"]),
    ("seven_hdrenc.7z", fixture_7z_hdrenc, ["7Z 容器（头部已加密）"]),
    ("mp3_frames.mp3", fixture_mp3_frames, ["MP3 帧", "flag{mp3bits}"]),
    ("pdf_objects.pdf", fixture_pdf, ["PDF", "flag{pdf_embedded}"]),
    ("zip_descriptor.zip", fixture_zip_descriptor, ["descriptor.txt", "flag{zip_descriptor}"]),
    ("zip_comment.zip", fixture_zip_comment, ["ZIP 注释", "flag{zip_comment}"]),
    ("zip_lzma.zip", fixture_zip_lzma, ["lz.txt"]),
    ("zipcrypto_stored.zip", fixture_zipcrypto_stored, ["ZipCrypto 加密"]),
    ("zipcrypto_deflate.zip", fixture_zipcrypto_deflate, ["ZipCrypto 加密"]),
    ("zipcrypto_desc.zip", fixture_zipcrypto_desc, ["ZipCrypto 加密", "数据描述符"]),
    ("zip_pseudo.zip", fixture_zip_pseudo, ["伪加密", "flag{zip_pseudo}"]),
    ("re_pe.exe", fixture_re_pe, ["flag{re_pe_ok}"]),
    ("re_pe_upx.exe", fixture_re_pe_upx, ["flag{re_pe_ok}"]),
    ("re_pe_suspect.exe", fixture_re_pe_suspect, ["flag{re_pe_ok}"]),
    ("re_pe_hzn.exe", fixture_re_pe_hzn, ["flag{re_pe_ok}"]),
    ("solver_check.exe", fixture_solver_check, []),
    ("solver_aes.bin", fixture_solver_aes, []),
    ("re_elf.elf", fixture_re_elf, ["flag{re_elf_ok}"]),
    ("re_macho.bin", fixture_re_macho, ["flag{re_macho_ok}"]),
    ("zero_width.txt", fixture_zw_text, ["零宽字符隐写", "flag{zero_width}"]),
    ("qr_flag.png", fixture_qr, ["二维码", "flag{qr_builtin}"]),
    ("qr_flag_rot.png", fixture_qr_rot, ["二维码", "flag{qr_builtin}"]),
    ("lzma_unknown_binary.bin", fixture_lzma_unknown_binary, ["文件内发现 LZMA 流"]),
    ("lzma_unknown_text.bin", fixture_lzma_unknown_text, ["已解压", "flag{lzma_probe_full_decode}"]),
    ("rsa_pkcs1_private.pem", fixture_rsa_pkcs1_private, []),
    ("rsa_pkcs1_public.pem", fixture_rsa_pkcs1_public, []),
    ("rsa_spki_public.pem", fixture_rsa_spki_public, []),
    ("rsa_pkcs8_private.pem", fixture_rsa_pkcs8_private, []),
]


def build_fixtures():
    FIX.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, fn, expect in FIXTURES:
        data = fn()
        (FIX / name).write_bytes(data)
        entries.append({"name": name, "b64": base64.b64encode(data).decode(), "expect": expect})
    # inflate 单元
    sample = (b"misc-dashouzi inflate self-test " * 80)
    unit = {
        "kind": "inflate",
        "name": "zlib roundtrip 2.6KB",
        "comp": base64.b64encode(zlib.compress(sample, 9)).decode(),
        "sha256": hashlib.sha256(sample).hexdigest(),
    }
    (ROOT / "tests" / "fixtures.json").write_text(
        json.dumps({"fixtures": entries, "units": [unit]}, ensure_ascii=False, indent=1), encoding="utf-8")
    return entries, [unit]


def read(p):
    return (SRC / p).read_text(encoding="utf-8")


def background_css():
    """把本地参考图内联成 CSS 变量；找不到就退回纯色背景。--no-bg 强制纯色（发人用）。"""
    if "--no-bg" in sys.argv:
        return "none"
    for p in (ROOT / ".scratch" / "atri-bg.jpg", Path("E:/ANOTHER/gura/R-C.jpg")):
        if p.exists():
            data = base64.b64encode(p.read_bytes()).decode()
            return f'url("data:image/jpeg;base64,{data}")'
    return "none"


# 核心模块加载顺序的**唯一真理源**：build.py 拼单文件、tests/run.js 加载 Node 回归都读这里。
# 新增模块只改这一处（build.py 会把它写进 tests/modules.json）。
CORE_MODULES = [
    "00-util.js", "10-inflate.js", "12-encode.js", "13-lzma.js", "14-qr.js", "15-bar.js",
    "16-rsa.js", "17-quadgrams.js", "18-classic.js", "19-xor.js",
    "20-png.js", "30-jpeg.js", "40-bmp.js", "50-formats.js", "52-carrier.js", "53-pdf.js",
    "55-archives.js", "56-zipcrack.js", "57-re.js", "58-solver.js", "60-scan.js", "61-drawn.js", "62-audio.js", "64-pcap.js", "65-diff.js",
    "66-spectrum.js", "70-analyze.js", "75-companion.js", "76-changelog.js", "78-nodes.js",
]


def source_version() -> str:
    m = re.search(r"const VERSION = '([^']+)'", read("00-util.js"))
    if not m:
        raise SystemExit("00-util.js 里找不到 VERSION")
    return m.group(1)


def main():
    fixtures, units = build_fixtures()
    version = source_version()
    core = "\n\n".join(read(f) for f in CORE_MODULES)
    (ROOT / "tests" / "modules.json").write_text(
        json.dumps({"core": CORE_MODULES, "version": version}, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8")
    ui = read("80-ui.js")
    css = read("style.css").replace("--bg-image: /*__BG_IMAGE__*/none;", f"--bg-image: {background_css()};")
    html = read("index.html")
    # 无壁纸构建（发布用）给 body 打标：CSS 据此收窄侧栏头图区，不留一块空白
    if "--no-bg" in sys.argv:
        html = html.replace("<body>", '<body class="no-bg">', 1)
    # 版本号只有 00-util.js 一个真理源，构建时注入顶栏，避免三处手改漂移
    html, nver = re.subn(r'(<span class="ver" id="ver">)[^<]*(</span>)', r'\g<1>v' + version + r'\g<2>', html)
    if nver != 1:
        raise SystemExit(f"index.html 里应该正好一个版本号占位，实际 {nver} 个")
    selftest = "window.SELFTEST = " + json.dumps({"fixtures": fixtures, "units": units}, ensure_ascii=False) + ";"
    for name, text in [("core", core), ("ui", ui), ("selftest", selftest)]:
        if "</script" in text.lower():
            raise SystemExit(f"{name} 内含 </script>，需要转义")
    if "</style" in css.lower():
        raise SystemExit("CSS 内含 </style>，需要转义")
    html = html.replace("/*__STYLE__*/", css)
    html = html.replace("/*__CORE__*/", core)
    html = html.replace("/*__SELFTEST__*/", selftest)
    html = html.replace("/*__UI__*/", ui)
    leftovers = [p for p in ("/*__STYLE__*/", "/*__CORE__*/", "/*__SELFTEST__*/", "/*__UI__*/", "/*__BG_IMAGE__*/") if p in html]
    if leftovers:
        raise SystemExit("占位符未被替换：" + ", ".join(leftovers))
    if ("v" + version) not in html:
        raise SystemExit("产物里没有当前版本号")
    if "window.SELFTEST" not in html or "globalThis.MDZ" not in html:
        raise SystemExit("产物缺少核心/自检注入")
    OUT.write_text(html, encoding="utf-8")
    print(f"built {OUT} ({OUT.stat().st_size} bytes)")
    print(f"fixtures: {len(fixtures)} in {FIX}")


if __name__ == "__main__":
    main()
