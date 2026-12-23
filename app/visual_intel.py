"""Visual intelligence: screenshot OCR, perceptual hashing, brand lookalike.

Honest capability reporting: OCR runs only when pytesseract + the
Tesseract binary are present; otherwise status is ``unavailable`` and the
agent falls back to caller-supplied ``image_text``. Image decoding uses
Pillow when installed, else a pure-Python PNG/PPM/BMP decoder. Nothing is
fetched from the network and image bytes are never written to disk.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
import shutil
import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_VISUAL = "visual_intel"
MAX_IMAGE_BYTES = 8 * 1024 * 1024

# Brand visual profiles: display names (EN/AR) + dominant brand colours
# (approximate public brand colours, used only as a weak similarity cue).
BRAND_PROFILES: dict[str, dict] = {
    "emiratesnbd": {"names": ("emirates nbd", "الإمارات دبي الوطني"),
                    "colors": ((0, 84, 159), (0, 160, 220))},
    "adcb": {"names": ("adcb", "abu dhabi commercial bank", "بنك أبوظبي التجاري"),
             "colors": ((200, 16, 46), (120, 0, 30))},
    "mashreq": {"names": ("mashreq", "المشرق"), "colors": ((0, 107, 84), (245, 130, 32))},
    "bankfab": {"names": ("first abu dhabi bank", "fab", "بنك أبوظبي الأول"),
                "colors": ((0, 51, 102), (0, 174, 239))},
    "adib": {"names": ("adib", "abu dhabi islamic bank", "مصرف أبوظبي الإسلامي"),
             "colors": ((0, 104, 74), (196, 162, 92))},
    "abudhabipolice": {"names": ("abu dhabi police", "شرطة أبوظبي"),
                       "colors": ((0, 61, 122), (190, 160, 60))},
    "dubaipolice": {"names": ("dubai police", "شرطة دبي"),
                    "colors": ((0, 90, 60), (190, 160, 60))},
    "salik": {"names": ("salik", "سالك"), "colors": ((0, 122, 204), (240, 140, 0))},
    "uaepass": {"names": ("uae pass", "الهوية الرقمية"),
                "colors": ((0, 130, 110), (20, 60, 90))},
    "emiratespost": {"names": ("emirates post", "بريد الإمارات"),
                     "colors": ((0, 90, 170), (220, 40, 40))},
    "etisalat": {"names": ("etisalat", "e&", "اتصالات"),
                 "colors": ((220, 0, 60), (30, 30, 30))},
    "rakbank": {"names": ("rakbank", "بنك رأس الخيمة"),
                "colors": ((160, 0, 40), (60, 60, 60))},
}

_LOGIN_CUES = ("sign in", "log in", "login", "username", "user id", "password",
               "تسجيل الدخول", "اسم المستخدم", "كلمة المرور", "كلمة السر")
_SECRET_CUES = ("otp", "one-time", "verification code", "card number", "cvv",
                "رمز التحقق", "رقم البطاقة", "الرقم السري")
_URGENCY_CUES = ("urgent", "immediately", "suspended", "verify now", "عاجل",
                 "فوراً", "فورا", "تم إيقاف", "تحقق الآن")


@dataclass
class ImageInfo:
    format: str = "unknown"
    width: int = 0
    height: int = 0
    sha256: str = ""
    ahash: str = ""
    dhash: str = ""
    dominant_colors: list[tuple[int, int, int]] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    decoded: bool = False
    detail: str = ""


def ocr_status() -> dict:
    """Report OCR capability honestly; never claim it ran when it cannot."""
    try:
        import pytesseract  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError:
        return {"status": "unavailable",
                "detail": "pytesseract/Pillow not installed (ocr extra)"}
    if not shutil.which("tesseract"):
        return {"status": "unavailable",
                "detail": "tesseract binary not found on PATH"}
    return {"status": "available", "detail": "pytesseract + tesseract present"}


def ocr_image_bytes(data: bytes, languages: str = "ara+eng") -> tuple[str, str]:
    """Return (text, status). Status is ok/unavailable/failed."""
    st = ocr_status()
    if st["status"] != "available":
        return "", f"unavailable: {st['detail']}"
    try:
        import pytesseract
        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            return pytesseract.image_to_string(img, lang=languages).strip(), "ok"
    except Exception as exc:  # noqa: BLE001 - report, never crash analysis
        return "", f"failed: {type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------- #
# Pure-Python decoding fallback (PNG / PPM / PGM / BMP) -> grayscale+RGB grid
# --------------------------------------------------------------------------- #
def _decode_png(data: bytes) -> tuple[int, int, list[tuple[int, int, int]]]:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not png")
    pos, idat, w, h, depth, ctype, interlace = 8, b"", 0, 0, 8, 2, 0
    palette: list[tuple[int, int, int]] = []
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype_chunk = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if ctype_chunk == b"IHDR":
            w, h, depth, ctype, _c, _f, interlace = struct.unpack(">IIBBBBB", chunk)
        elif ctype_chunk == b"PLTE":
            palette = [tuple(chunk[i:i + 3]) for i in range(0, len(chunk) - 2, 3)]  # type: ignore[misc]
        elif ctype_chunk == b"IDAT":
            idat += chunk
        pos += 12 + length
    if interlace:
        raise ValueError("interlaced png needs Pillow")
    if depth not in (8, 16):
        raise ValueError(f"png bit depth {depth} needs Pillow")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[ctype]
    step = channels * (depth // 8)
    raw = zlib.decompress(idat)
    stride = w * step
    pixels: list[tuple[int, int, int]] = []
    prev = bytearray(stride)
    off = 0
    for _y in range(h):
        filt = raw[off]; off += 1
        line = bytearray(raw[off:off + stride]); off += stride
        for i in range(stride):
            a = line[i - step] if i >= step else 0
            b = prev[i]
            c = prev[i - step] if i >= step else 0
            if filt == 1:
                line[i] = (line[i] + a) & 0xFF
            elif filt == 2:
                line[i] = (line[i] + b) & 0xFF
            elif filt == 3:
                line[i] = (line[i] + (a + b) // 2) & 0xFF
            elif filt == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 0xFF
        prev = line
        for x in range(w):
            px = line[x * step:(x + 1) * step]
            vals = [px[i * (depth // 8)] for i in range(channels)]
            if ctype == 0:
                pixels.append((vals[0], vals[0], vals[0]))
            elif ctype == 3:
                pixels.append(palette[vals[0]] if vals[0] < len(palette) else (0, 0, 0))
            else:
                pixels.append((vals[0], vals[1], vals[2]))
    return w, h, pixels


def _decode_pnm(data: bytes) -> tuple[int, int, list[tuple[int, int, int]]]:
    m = re.match(rb"(P[2356])\s+(\d+)\s+(\d+)\s+(\d+)\s", data)
    if not m:
        raise ValueError("not pnm")
    kind, w, h, maxv = m.group(1).decode(), int(m.group(2)), int(m.group(3)), int(m.group(4))
    body = data[m.end():]
    scale = lambda v: v * 255 // maxv if maxv else 0  # noqa: E731
    pixels = []
    if kind in ("P6", "P5"):
        ch = 3 if kind == "P6" else 1
        for i in range(w * h):
            vals = [scale(body[i * ch + j]) for j in range(ch)]
            pixels.append(tuple(vals) if ch == 3 else (vals[0],) * 3)  # type: ignore[arg-type]
    else:
        nums = [int(n) for n in body.split()]
        ch = 3 if kind == "P3" else 1
        for i in range(w * h):
            vals = [scale(nums[i * ch + j]) for j in range(ch)]
            pixels.append(tuple(vals) if ch == 3 else (vals[0],) * 3)  # type: ignore[arg-type]
    return w, h, pixels


def _decode_bmp(data: bytes) -> tuple[int, int, list[tuple[int, int, int]]]:
    if data[:2] != b"BM":
        raise ValueError("not bmp")
    offset = struct.unpack("<I", data[10:14])[0]
    w, h = struct.unpack("<ii", data[18:26])
    bpp = struct.unpack("<H", data[28:30])[0]
    if bpp not in (24, 32):
        raise ValueError("bmp bpp needs Pillow")
    flip = h > 0
    h = abs(h)
    ch = bpp // 8
    row = ((w * ch + 3) // 4) * 4
    pixels = []
    for y in range(h):
        src_y = (h - 1 - y) if flip else y
        base = offset + src_y * row
        for x in range(w):
            b, g, r = data[base + x * ch:base + x * ch + 3]
            pixels.append((r, g, b))
    return w, h, pixels


def _grid(w: int, h: int, pixels, gw: int, gh: int) -> list[list[float]]:
    out = []
    for gy in range(gh):
        row = []
        for gx in range(gw):
            x0, x1 = gx * w // gw, max(gx * w // gw + 1, (gx + 1) * w // gw)
            y0, y1 = gy * h // gh, max(gy * h // gh + 1, (gy + 1) * h // gh)
            total, n = 0.0, 0
            for y in range(y0, min(y1, h)):
                for x in range(x0, min(x1, w)):
                    r, g, b = pixels[y * w + x]
                    total += 0.299 * r + 0.587 * g + 0.114 * b
                    n += 1
            row.append(total / n if n else 0.0)
        out.append(row)
    return out


def perceptual_hashes(w: int, h: int, pixels) -> tuple[str, str]:
    g8 = _grid(w, h, pixels, 8, 8)
    flat = [v for row in g8 for v in row]
    mean = sum(flat) / len(flat)
    ahash = "".join("1" if v > mean else "0" for v in flat)
    g9 = _grid(w, h, pixels, 9, 8)
    dhash = "".join("1" if g9[y][x] > g9[y][x + 1] else "0"
                    for y in range(8) for x in range(8))
    return f"{int(ahash, 2):016x}", f"{int(dhash, 2):016x}"


def hash_distance(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def analyse_image(data: bytes) -> ImageInfo:
    info = ImageInfo(sha256=hashlib.sha256(data).hexdigest())
    if len(data) > MAX_IMAGE_BYTES:
        info.detail = f"image too large ({len(data)} bytes, cap {MAX_IMAGE_BYTES})"
        return info
    fmt = ("png" if data[:8] == b"\x89PNG\r\n\x1a\n" else
           "jpeg" if data[:3] == b"\xff\xd8\xff" else
           "gif" if data[:6] in (b"GIF87a", b"GIF89a") else
           "bmp" if data[:2] == b"BM" else
           "pnm" if data[:2] in (b"P2", b"P3", b"P5", b"P6") else "unknown")
    info.format = fmt
    w = h = 0
    pixels = None
    try:
        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            info.metadata = {str(k): str(v)[:120] for k, v in img.info.items()
                             if k not in ("exif", "icc_profile")}
            rgb = img.convert("RGB")
            w, h = rgb.size
            small = rgb.resize((min(w, 256), max(1, min(h, 256) * h // max(w, 1))))
            pixels = list(small.getdata())
            w, h = small.size
            info.width, info.height = rgb.size
    except ImportError:
        try:
            if fmt == "png":
                w, h, pixels = _decode_png(data)
            elif fmt == "pnm":
                w, h, pixels = _decode_pnm(data)
            elif fmt == "bmp":
                w, h, pixels = _decode_bmp(data)
            info.width, info.height = w, h
        except Exception as exc:  # noqa: BLE001
            info.detail = f"decode failed without Pillow: {exc}"
    except Exception as exc:  # noqa: BLE001
        info.detail = f"decode failed: {type(exc).__name__}: {exc}"
    if pixels and w and h:
        # Downsample huge pure-python decodes before hashing.
        if w > 512 or h > 512:
            step = max(w, h) // 512 + 1
            pixels = [pixels[y * w + x] for y in range(0, h, step)
                      for x in range(0, w, step)]
            w, h = len(range(0, w, step)), len(range(0, h, step))
        info.ahash, info.dhash = perceptual_hashes(w, h, pixels)
        quant = Counter((r // 32 * 32, g // 32 * 32, b // 32 * 32)
                        for r, g, b in pixels[::max(1, len(pixels) // 20000)])
        info.dominant_colors = [c for c, _ in quant.most_common(5)]
        info.decoded = True
    return info


def _color_close(a, b, tol: int = 70) -> bool:
    return sum((x - y) ** 2 for x, y in zip(a, b)) ** 0.5 <= tol


def _ev(code: str, title: str, detail: str, points: int) -> Evidence:
    return Evidence(code=code, title=title, detail=detail, points=points,
                    agent=AGENT_VISUAL)


def visual_agent(req: AnalysisRequest) -> AgentResult:
    evidence: list[Evidence] = []
    notes: list[str] = []
    text = (req.image_text or "").strip()
    data: bytes | None = None
    raw = getattr(req, "image_base64", None)
    if raw:
        try:
            data = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            notes.append("image_base64 was not valid base64; ignored.")
    if data:
        info = analyse_image(data)
        notes.append(
            f"Image {info.format} {info.width}x{info.height} sha256={info.sha256[:16]}…"
            + (f" ahash={info.ahash} dhash={info.dhash}" if info.decoded
               else f" ({info.detail or 'not decoded'})"))
        if not text:
            ocr_text, status = ocr_image_bytes(data)
            notes.append(f"OCR status: {status}")
            text = ocr_text
    if not text and not data:
        return AgentResult(AGENT_VISUAL, 0, 0.55, [],
                           ["No screenshot or screenshot text supplied."])

    lowered = text.lower()
    claimed = [brand for brand, prof in BRAND_PROFILES.items()
               if any(name in lowered for name in prof["names"])]
    login = [c for c in _LOGIN_CUES if c in lowered]
    secret = [c for c in _SECRET_CUES if c in lowered]
    urgency = [c for c in _URGENCY_CUES if c in lowered]
    url = (req.url or "").lower()

    for brand in claimed:
        from .agents import BRANDS  # local import: avoid cycle at module load
        legit = BRANDS.get(brand, ())
        on_legit = bool(url) and any(d in url for d in legit)
        if not on_legit:
            evidence.append(_ev(
                "visual_brand_claim",
                f"Screenshot claims to be '{brand}' outside its official channel",
                "Brand name/logo text in screenshot; no official-domain context", 30))
        if data:
            info = analyse_image(data)
            if info.decoded and any(
                    _color_close(dc, bc) for dc in info.dominant_colors
                    for bc in BRAND_PROFILES[brand]["colors"]):
                evidence.append(_ev(
                    "visual_brand_colors",
                    f"Screenshot colours match '{brand}' brand palette",
                    f"dominant={info.dominant_colors[:3]}", 15))
    if login and claimed:
        evidence.append(_ev(
            "visual_fake_login",
            "Branded login form shown in screenshot",
            ", ".join(login[:4]), 30))
    elif login:
        evidence.append(_ev(
            "visual_login_form", "Login form cues in screenshot",
            ", ".join(login[:4]), 15))
    if secret:
        evidence.append(_ev(
            "visual_secret_request",
            "Screenshot asks for OTP/card secret",
            ", ".join(secret[:4]), 35))
    if urgency and (login or secret or claimed):
        evidence.append(_ev(
            "visual_urgency", "Urgency pressure in screenshot",
            ", ".join(urgency[:4]), 15))
    score = min(100, sum(e.points for e in evidence))
    return AgentResult(AGENT_VISUAL, score, 0.9 if evidence else 0.55,
                       evidence, notes)
