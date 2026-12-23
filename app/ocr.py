"""Optional screenshot OCR.

The core stays dependency-free: OCR runs only when the operator installs
the ``ocr`` extra (Pillow + pytesseract) and the Tesseract binary with the
languages they need (for example ``ara+fas+eng``). Without it, callers can
pass already-extracted text via ``image_text`` instead.
"""

from __future__ import annotations

from pathlib import Path


class OCRUnavailable(RuntimeError):
    """Raised when OCR dependencies or the Tesseract binary are missing."""


def extract_text(image_path: str | Path, languages: str = "ara+fas+eng") -> str:
    try:
        import pytesseract
        from PIL import Image
    except ImportError as exc:
        raise OCRUnavailable(
            "OCR is not installed. Run: pip install -e '.[ocr]' and install "
            "the Tesseract binary, or pass the screenshot text with "
            "--image-text."
        ) from exc

    try:
        with Image.open(image_path) as image:
            return pytesseract.image_to_string(image, lang=languages).strip()
    except Exception as exc:  # missing binary / language pack / bad image
        raise OCRUnavailable(
            f"OCR failed ({type(exc).__name__}: {exc}). Check that Tesseract "
            f"and the '{languages}' language data are installed."
        ) from exc
