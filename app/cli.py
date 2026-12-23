"""Command-line interface: no server or API key required.

Examples:
    phishguard --url "https://paypa1-secure.example/login"
    phishguard --text "URGENT: verify your account ..." --no-llm
    echo "suspicious message" | phishguard
"""

from __future__ import annotations

import argparse
import json
import sys

from .eml_parser import parse_eml_file
from .ocr import OCRUnavailable, extract_text
from .orchestrator import Orchestrator
from .schemas import AnalysisRequest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phishguard")
    parser.add_argument("--url")
    parser.add_argument("--text")
    parser.add_argument("--subject")
    parser.add_argument("--sender")
    parser.add_argument("--reply-to")
    parser.add_argument("--image", help="screenshot to OCR (needs the ocr extra)")
    parser.add_argument("--image-text", help="text already extracted from a screenshot")
    parser.add_argument("--eml", help="analyse a saved .eml email file")
    parser.add_argument("--phone", help="caller/sender phone number to check")
    parser.add_argument("--qr-payload", help="decoded QR-code payload to analyse")
    parser.add_argument("--deep-scan", action="store_true",
                        help="SSRF-safe page inspection (no JS, no form submit)")
    parser.add_argument("--network-checks", action="store_true",
                        help="opt-in DNS/TLS/domain-age checks (no page fetch)")
    parser.add_argument("--no-llm", action="store_true",
                        help="deterministic agents only")
    args = parser.parse_args(argv)

    image_text = args.image_text
    if args.image:
        try:
            image_text = extract_text(args.image)
        except OCRUnavailable as exc:
            parser.error(str(exc))
            return 2

    text = args.text
    if not args.eml and not args.url and not text and not image_text and not args.phone and not args.qr_payload and not sys.stdin.isatty():
        text = sys.stdin.read().strip() or None

    if args.eml:
        request = parse_eml_file(args.eml)
        request.use_llm = not args.no_llm
        request.network_checks = args.network_checks
        request.deep_scan = args.deep_scan
    else:
        request = AnalysisRequest(
            url=args.url, text=text, image_text=image_text, subject=args.subject,
            phone_number=args.phone, qr_payload=args.qr_payload,
            sender=args.sender, reply_to=args.reply_to,
            use_llm=not args.no_llm, network_checks=args.network_checks,
            deep_scan=args.deep_scan,
        )
    try:
        report = Orchestrator().analyse(request)
    except ValueError as exc:
        parser.error(str(exc))
        return 2
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    return 0 if report.verdict.value == "benign" else 1


if __name__ == "__main__":
    raise SystemExit(main())
