"""Visual brand comparison against a reference-image registry.

Operators register genuine brand screenshots/logos (perceptual hash +
quantised colour histogram are stored, never the image itself). An
uploaded screenshot is compared against every reference; each match
reports explainable evidence: aHash/dHash distance, colour-histogram
overlap, OCR brand claim, and whether the accompanying URL is on the
brand's official domain. A high visual similarity to a genuine brand
page combined with a non-official domain is impersonation evidence;
similarity alone is never presented as proof.

Seed data is metadata only (brand names + official domains from the
existing profiles): no reference hashes are fabricated, so comparison
matches nothing until an operator registers real reference images.
"""

from __future__ import annotations

import json
import math
import os
import sqlite3
import threading
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from .visual_intel import (BRAND_PROFILES, analyse_image, hash_distance,
                           ocr_image_bytes)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS visual_references (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    brand TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    official_domains TEXT NOT NULL DEFAULT '[]',
    ahash TEXT NOT NULL DEFAULT '',
    dhash TEXT NOT NULL DEFAULT '',
    color_histogram TEXT NOT NULL DEFAULT '{}',
    dominant_colors TEXT NOT NULL DEFAULT '[]',
    sha256 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_visual_brand ON visual_references(brand);
"""


def color_histogram(data: bytes) -> dict[str, float]:
    """Normalised 4x4x4 RGB histogram (keys 'r,g,b' bucket centres)."""
    pixels = _pixels(data)
    if not pixels:
        return {}
    step = max(1, len(pixels) // 20000)
    counts = Counter((r // 64, g // 64, b // 64) for r, g, b in pixels[::step])
    total = sum(counts.values())
    return {f"{r * 64 + 32},{g * 64 + 32},{b * 64 + 32}": n / total
            for (r, g, b), n in counts.items()}


def _pixels(data: bytes) -> list[tuple[int, int, int]]:
    try:
        import io

        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            rgb = img.convert("RGB")
            rgb.thumbnail((256, 256))
            return list(rgb.getdata())
    except ImportError:
        pass
    except Exception:  # noqa: BLE001 - undecodable image
        return []
    from . import visual_intel as vi
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            return vi._decode_png(data)[2]
        if data[:2] in (b"P2", b"P3", b"P5", b"P6"):
            return vi._decode_pnm(data)[2]
        if data[:2] == b"BM":
            return vi._decode_bmp(data)[2]
    except Exception:  # noqa: BLE001
        return []
    return []


def histogram_overlap(a: dict[str, float], b: dict[str, float]) -> float:
    """Histogram intersection in [0, 1]; 1 = identical distribution."""
    if not a or not b:
        return 0.0
    return round(sum(min(a[k], b.get(k, 0.0)) for k in a), 4)


def _official_domains(brand: str) -> list[str]:
    try:
        from .agents import BRANDS
        return list(BRANDS.get(brand, ()))
    except Exception:  # noqa: BLE001
        return []


class VisualRegistry:
    def __init__(self, path: str | Path | None = None):
        self.path = str(path or os.environ.get(
            "PHISHGUARD_VISUAL_DB",
            os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db")))
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def seed_brand_profiles(self) -> int:
        """Register brand metadata (no image) for known UAE brands.

        Idempotent; metadata rows carry no hash and never match.
        Returns number of brands seeded.
        """
        seeded = 0
        with self._lock, self._connect() as conn:
            for brand in BRAND_PROFILES:
                exists = conn.execute(
                    "SELECT 1 FROM visual_references WHERE brand=?",
                    (brand,)).fetchone()
                if not exists:
                    conn.execute(
                        "INSERT INTO visual_references (brand, label,"
                        " official_domains, created_at) VALUES (?,?,?,?)",
                        (brand, "seed profile (register a reference image)",
                         json.dumps(_official_domains(brand)),
                         datetime.now(UTC).isoformat()))
                    seeded += 1
        return seeded

    def register(self, brand: str, image: bytes, label: str = "",
                 official_domains: list[str] | None = None) -> dict:
        info = analyse_image(image)
        if not info.decoded:
            raise ValueError(
                f"reference image could not be decoded: {info.detail}")
        domains = official_domains or _official_domains(brand)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO visual_references (brand, label,"
                " official_domains, ahash, dhash, color_histogram,"
                " dominant_colors, sha256, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (brand.lower(), label, json.dumps(domains), info.ahash,
                 info.dhash, json.dumps(color_histogram(image)),
                 json.dumps(info.dominant_colors), info.sha256,
                 datetime.now(UTC).isoformat()))
            ref_id = cur.lastrowid
        return self.get(ref_id)  # type: ignore[return-value]

    def get(self, ref_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM visual_references WHERE id=?",
                (ref_id,)).fetchone()
        return _row(row) if row else None

    def list(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM visual_references ORDER BY brand, id"
            ).fetchall()
        return [_row(r) for r in rows]

    def compare(self, image: bytes, ocr_text: str = "",
                url: str = "") -> dict:
        """Compare an uploaded image against all references."""
        info = analyse_image(image)
        text = ocr_text.strip()
        ocr_status = "supplied" if text else "not run"
        if not text:
            text, ocr_status = ocr_image_bytes(image)
        result: dict = {
            "image": {"format": info.format, "width": info.width,
                      "height": info.height, "sha256": info.sha256,
                      "decoded": info.decoded, "ahash": info.ahash,
                      "dhash": info.dhash},
            "ocr_status": ocr_status,
            "matches": [],
            "evidence": [],
        }
        if not info.decoded:
            result["evidence"].append({
                "code": "visual_undecodable", "points": 0,
                "detail": info.detail or "image could not be decoded"})
            return result
        histogram = color_histogram(image)
        lowered = text.lower()
        host = (urlparse(url).hostname or "").lower() if url else ""
        for ref in self.list():
            if not ref["ahash"]:
                continue  # seed metadata only; never matches
            a_dist = hash_distance(info.ahash, ref["ahash"])
            d_dist = hash_distance(info.dhash, ref["dhash"])
            overlap = histogram_overlap(histogram, ref["color_histogram"])
            hash_sim = 1 - (a_dist + d_dist) / 128
            similarity = round(0.7 * hash_sim + 0.3 * overlap, 4)
            brand = ref["brand"]
            names = BRAND_PROFILES.get(brand, {}).get("names", (brand,))
            claimed = any(name in lowered for name in names)
            domains = ref["official_domains"] or _official_domains(brand)
            on_official = bool(host) and any(
                host == d or host.endswith("." + d) for d in domains)
            match = {
                "reference_id": ref["id"], "brand": brand,
                "label": ref["label"], "similarity": similarity,
                "ahash_distance": a_dist, "dhash_distance": d_dist,
                "color_overlap": overlap,
                "ocr_brand_claim": claimed,
                "url_host": host or None,
                "on_official_domain": on_official if host else None,
                "official_domains": domains,
            }
            result["matches"].append(match)
            if similarity >= 0.85 and host and not on_official:
                result["evidence"].append({
                    "code": "visual_impersonation", "points": 55,
                    "detail": (f"image is {similarity:.0%} similar to a "
                               f"genuine '{brand}' reference (aHash "
                               f"distance {a_dist}/64, dHash {d_dist}/64, "
                               f"colour overlap {overlap:.0%}) but is "
                               f"served from non-official host {host}")})
            elif similarity >= 0.85 and claimed and not host:
                result["evidence"].append({
                    "code": "visual_brand_lookalike", "points": 30,
                    "detail": (f"image is {similarity:.0%} similar to a "
                               f"genuine '{brand}' reference and OCR "
                               f"claims the brand; no URL context supplied")})
            if claimed and host and not on_official and similarity < 0.85:
                result["evidence"].append({
                    "code": "visual_claim_domain_mismatch", "points": 35,
                    "detail": (f"OCR claims '{brand}' but host {host} is "
                               f"not an official domain {domains}")})
        result["matches"].sort(key=lambda m: -m["similarity"])
        result["score"] = min(100, sum(e["points"]
                                       for e in result["evidence"]))
        if not any(m["ahash_distance"] is not None
                   for m in result["matches"]):
            result["note"] = ("no reference images registered yet; "
                              "register genuine brand references to "
                              "enable matching")
        return result


def _row(row: sqlite3.Row) -> dict:
    data = dict(row)
    for field in ("official_domains", "color_histogram", "dominant_colors"):
        try:
            data[field] = json.loads(data[field])
        except (json.JSONDecodeError, TypeError):
            data[field] = [] if field != "color_histogram" else {}
    data["has_reference_image"] = bool(data.get("ahash"))
    return data


def similarity_explained(similarity: float) -> str:
    if math.isnan(similarity):
        return "unknown"
    return ("near-identical" if similarity >= 0.95 else
            "highly similar" if similarity >= 0.85 else
            "somewhat similar" if similarity >= 0.65 else "dissimilar")
