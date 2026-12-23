"""Safe attachment intelligence agent (v4).

Static, in-memory inspection only: bytes are hashed and pattern-scanned,
archives are *listed* from their central directory, and nothing is ever
executed, extracted to disk, or opened with a document parser. Guards:
decoded-size cap, archive entry-count cap, total-uncompressed cap and
compression-ratio cap (zip-bomb shapes are flagged from metadata alone,
without decompressing a single entry).

Input convention (matches the existing attachment agent): each item in
``req.attachments`` is a dict with ``filename`` and optionally
``content_base64``. ``analyse_attachment_bytes`` is the registrable
per-file entry point for callers that already hold raw bytes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
import zipfile

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_ATTACHMENT_INTEL = "attachment_intel"

MAX_DECODED_BYTES = 10 * 1024 * 1024      # refuse to scan beyond this
MAX_ZIP_ENTRIES = 1_000
MAX_ZIP_UNCOMPRESSED = 100 * 1024 * 1024
MAX_ZIP_RATIO = 100                        # uncompressed : compressed

EXECUTABLE_EXTS = {
    "exe", "scr", "com", "msi", "dll", "jar", "apk", "dmg", "pkg",
    "deb", "rpm", "elf", "bin", "run", "appimage",
}
SCRIPT_EXTS = {
    "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "lnk", "reg", "sh", "py", "rb", "pl", "php", "scr",
}
MACRO_EXTS = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlsb"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "tar", "bz2", "xz", "iso", "img"}
DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf",
            "odt", "ods", "txt", "csv"}
IMAGE_EXTS = {"jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "tiff"}
DECOY_EXTS = DOC_EXTS | IMAGE_EXTS

# Magic-byte signatures -> canonical kind. Order matters (longest first
# is unnecessary here; prefixes are mutually exclusive in practice).
_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "windows_executable"),
    (b"\x7fELF", "elf_executable"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),          # empty archive
    (b"\xd0\xcf\x11\xe0", "ole_office"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"#!", "script"),
)
_KIND_EXTS = {
    "windows_executable": EXECUTABLE_EXTS | {"cpl", "ocx", "sys"},
    "elf_executable": EXECUTABLE_EXTS | {"so"},
    "pdf": {"pdf"},
    "zip": ARCHIVE_EXTS | {"docx", "xlsx", "pptx", "odt", "ods",
                           "jar", "apk", "epub"} | MACRO_EXTS,
    "ole_office": {"doc", "xls", "ppt", "msg", "dot", "xlt"},
    "png": {"png"}, "jpeg": {"jpg", "jpeg"}, "gif": {"gif"},
    "rar": {"rar"}, "7z": {"7z"}, "gzip": {"gz", "tgz"},
    "script": SCRIPT_EXTS,
}

_PDF_MARKERS: tuple[tuple[bytes, str, str, int], ...] = (
    (b"/Launch", "pdf_launch_action", "PDF /Launch action (runs a program)", 55),
    (b"/JavaScript", "pdf_javascript", "PDF contains JavaScript", 45),
    (b"/JS", "pdf_javascript", "PDF contains JavaScript (/JS)", 45),
    (b"/OpenAction", "pdf_open_action", "PDF /OpenAction (runs on open)", 35),
    (b"/AA", "pdf_additional_actions", "PDF additional-actions trigger", 25),
    (b"/EmbeddedFile", "pdf_embedded_file", "PDF embeds another file", 30),
    (b"/URI", "pdf_uri_action", "PDF carries a URI action", 10),
)
_OFFICE_MACRO_MARKERS = (b"vbaProject.bin", b"_VBA_PROJECT", b"VBA/")
_SCRIPT_MARKERS = (b"powershell", b"invoke-expression", b"downloadstring",
                   b"wscript.shell", b"createobject", b"cmd /c", b"certutil")


def _finish(evidence: list[Evidence], notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    return AgentResult(agent=AGENT_ATTACHMENT_INTEL, score=score,
                       confidence=0.9 if evidence else 0.55,
                       evidence=evidence, notes=notes)


def detect_kind(data: bytes) -> str | None:
    for magic, kind in _MAGICS:
        if data.startswith(magic):
            return kind
    return None


def _ext(name: str) -> str:
    parts = name.lower().rsplit(".", 1)
    return parts[-1] if len(parts) == 2 else ""


def _scan_zip(name: str, data: bytes, add, notes: list[str]) -> None:
    """List-only archive inspection; never decompresses an entry."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        add("archive_unreadable", "Archive cannot be listed safely",
            f"{name}: {type(exc).__name__}; unscannable archives are a "
            "classic scanner-evasion shape", 25)
        return

    if len(infos) > MAX_ZIP_ENTRIES:
        add("zip_entry_flood", "Archive entry-count flood",
            f"{len(infos)} entries (cap {MAX_ZIP_ENTRIES})", 40)
    total_uncompressed = sum(i.file_size for i in infos)
    total_compressed = sum(i.compress_size for i in infos) or 1
    if total_uncompressed > MAX_ZIP_UNCOMPRESSED:
        add("zip_bomb_size", "Archive expands beyond safe cap",
            f"{total_uncompressed // (1024 * 1024)} MiB uncompressed "
            f"from {len(data)} bytes", 50)
    elif total_uncompressed > 10 * 1024 * 1024 and \
            total_uncompressed / total_compressed > MAX_ZIP_RATIO:
        add("zip_bomb_ratio", "Extreme compression ratio (zip-bomb shape)",
            f"ratio {total_uncompressed // total_compressed}:1", 50)

    names = [i.filename for i in infos]
    if any(n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/")
           for n in names):
        add("zip_path_traversal", "Archive entry escapes extraction folder",
            "Entry names contain ../ or absolute paths", 40)
    inner_exts = [_ext(n) for n in names if not n.endswith("/")]
    if any(e in EXECUTABLE_EXTS or e in SCRIPT_EXTS for e in inner_exts):
        bad = sorted({e for e in inner_exts
                      if e in EXECUTABLE_EXTS or e in SCRIPT_EXTS})
        add("archive_contains_executable",
            "Archive contains executable/script payload",
            f"{name} contains .{', .'.join(bad)} entries", 50)
    if any(len(n.rsplit("/", 1)[-1].split(".")) >= 3
           and n.rsplit("/", 1)[-1].split(".")[-2].lower() in DECOY_EXTS
           for n in names):
        add("archive_double_extension",
            "Double-extension file inside archive",
            "Decoy document/image extension in front of the real one", 35)
    if any(e in ARCHIVE_EXTS for e in inner_exts):
        add("nested_archive", "Nested archive (layered evasion)",
            "Archives inside archives defeat single-pass scanning", 20)
    if any("vbaproject.bin" in n.lower() for n in names):
        add("office_macro_payload", "Office macro payload (vbaProject.bin)",
            f"{name} carries VBA macros", 55)
    notes.append(f"Archive listed only ({len(infos)} entries); "
                 "nothing extracted or executed.")


def analyse_attachment_bytes(filename: str, data: bytes) -> AgentResult:
    name = (filename or "attachment").strip()
    lower = name.lower()
    ext = _ext(lower)
    evidence: list[Evidence] = []
    notes: list[str] = []
    fired: set[str] = set()

    def add(code: str, title: str, detail: str, points: int) -> None:
        if code in fired:
            return
        fired.add(code)
        evidence.append(Evidence(code=code, title=title, detail=detail,
                                 points=points,
                                 agent=AGENT_ATTACHMENT_INTEL))

    digest = hashlib.sha256(data).hexdigest()
    add("attachment_sha256", "Attachment fingerprinted (SHA-256)",
        f"{name} sha256:{digest}", 0)
    notes.append(f"Size {len(data)} bytes; static scan only, "
                 "never executed or extracted.")

    parts = lower.split(".")
    if len(parts) >= 3 and parts[-2] in DECOY_EXTS:
        add("double_extension", "Double file extension",
            f"{name}: decoy .{parts[-2]} in front of real .{ext}", 35)
    if ext in EXECUTABLE_EXTS:
        add("executable_attachment", "Executable attachment", name, 65)
    elif ext in SCRIPT_EXTS:
        add("script_attachment", "Script attachment", name, 55)
    if ext in MACRO_EXTS:
        add("macro_enabled_document", "Macro-enabled Office document",
            name, 35)
    if re.search(r"[\u202e\u200e\u200f]", filename):
        add("rtl_override_filename",
            "Right-to-left override in filename",
            "Unicode bidi controls disguise the real extension", 45)

    if len(data) > MAX_DECODED_BYTES:
        add("attachment_oversize", "Attachment beyond safe scan cap",
            f"{len(data)} bytes > {MAX_DECODED_BYTES}; content not scanned",
            20)
        return _finish(evidence, notes)
    if not data:
        notes.append("Zero-byte attachment; name-based checks only.")
        return _finish(evidence, notes)

    kind = detect_kind(data)
    if kind:
        notes.append(f"Magic bytes identify content as: {kind}.")
        allowed = _KIND_EXTS.get(kind, set())
        if ext and allowed and ext not in allowed:
            add("extension_magic_mismatch",
                "Extension does not match file content",
                f"{name} claims .{ext} but magic bytes say {kind}", 45)
        if kind in {"windows_executable", "elf_executable"}:
            add("executable_content", "Executable content (magic bytes)",
                f"{name} is a {kind} regardless of its name", 65)
        if kind == "script":
            add("script_content", "Script content (shebang)", name, 45)

    lowered = data.lower()
    if kind == "pdf" or ext == "pdf":
        for marker, code, title, points in _PDF_MARKERS:
            if marker.lower() in lowered:
                add(code, title, f"{name} contains {marker.decode()}", points)
    if kind == "zip":
        _scan_zip(name, data, add, notes)
    if kind == "ole_office" or ext in {"doc", "xls", "ppt"}:
        if any(m.lower() in lowered for m in _OFFICE_MACRO_MARKERS):
            add("office_macro_payload", "Legacy Office macro markers",
                f"{name} contains VBA macro storage", 50)
    if kind == "script" or ext in SCRIPT_EXTS:
        hits = [m.decode() for m in _SCRIPT_MARKERS if m in lowered]
        if hits:
            add("script_downloader_markers",
                "Script downloader / shell markers",
                f"{name}: {', '.join(hits[:4])}", 40)
    return _finish(evidence, notes)


def attachment_intel_agent(req: AnalysisRequest) -> AgentResult:
    if not req.attachments:
        return _finish([], ["No attachments supplied."])
    evidence: list[Evidence] = []
    notes: list[str] = []
    for item in req.attachments:
        name = str(item.get("filename", "attachment"))
        raw = item.get("content_bytes")
        if isinstance(raw, (bytes, bytearray)):
            data = bytes(raw)
        else:
            encoded = item.get("content_base64")
            if isinstance(encoded, str) and encoded:
                try:
                    data = base64.b64decode(encoded, validate=False)
                except (binascii.Error, ValueError):
                    evidence.append(Evidence(
                        code="attachment_undecodable",
                        title="Attachment content cannot be decoded",
                        detail=name, points=20,
                        agent=AGENT_ATTACHMENT_INTEL))
                    continue
            else:
                data = b""
                notes.append(f"{name}: no content supplied; "
                             "name-based checks only.")
        result = analyse_attachment_bytes(name, data)
        evidence.extend(result.evidence)
        notes.extend(result.notes)
    return _finish(evidence, notes)
