"""Complete MIME parsing + SPF / DKIM / DMARC evaluation.

DNS is injectable (``resolver(name, rdtype) -> list[str]``) so logic is
fully testable offline. The default resolver uses DNS-over-HTTPS-free
stdlib paths only where possible: TXT lookups go through ``socket`` for
A/AAAA and a minimal DNS wire query for TXT/MX. Failures degrade to
``temperror``/``none`` — never to a fabricated pass.

DKIM: signature parsing, body-hash (bh=) verification and header-hash
recomputation are implemented for simple/relaxed canonicalisation;
RSA verification uses ``cryptography`` when installed, else the result
is honestly ``unverified``.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import socket
import struct
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

MAX_MIME_BYTES = 25 * 1024 * 1024
MAX_PARTS = 200


# --------------------------------------------------------------------------- #
# MIME inventory
# --------------------------------------------------------------------------- #
@dataclass
class MimePart:
    content_type: str
    filename: str | None
    size: int
    sha256: str
    disposition: str
    charset: str | None
    depth: int


@dataclass
class MimeInventory:
    headers: dict[str, list[str]] = field(default_factory=dict)
    parts: list[MimePart] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    defects: list[str] = field(default_factory=list)

    @property
    def attachments(self) -> list[MimePart]:
        return [p for p in self.parts if p.filename or p.disposition == "attachment"]


def parse_mime(data: bytes) -> MimeInventory:
    if len(data) > MAX_MIME_BYTES:
        raise ValueError(f"message too large ({len(data)} > {MAX_MIME_BYTES})")
    msg = BytesParser(policy=policy.default).parsebytes(data)
    inv = MimeInventory()
    for name, value in msg.items():
        inv.headers.setdefault(name, []).append(str(value).strip())
    inv.defects = [type(d).__name__ for d in msg.defects]

    def walk(part, depth: int) -> None:
        if len(inv.parts) >= MAX_PARTS:
            inv.defects.append("part_cap_reached")
            return
        if part.is_multipart():
            for child in part.get_payload():
                walk(child, depth + 1)
            return
        payload = part.get_payload(decode=True) or b""
        inv.parts.append(MimePart(
            content_type=part.get_content_type(),
            filename=part.get_filename(),
            size=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
            disposition=(part.get_content_disposition() or "").lower(),
            charset=part.get_content_charset(),
            depth=depth))
        if part.get_content_type() in ("text/plain", "text/html") \
                and not part.get_filename():
            try:
                text = part.get_content()
            except Exception:  # noqa: BLE001
                text = payload.decode("utf-8", "replace")
            if part.get_content_type() == "text/plain":
                inv.text_body += text + "\n"
            else:
                inv.html_body += text + "\n"

    walk(msg, 0)
    return inv


# --------------------------------------------------------------------------- #
# DNS resolver (injectable)
# --------------------------------------------------------------------------- #
def system_resolver(name: str, rdtype: str) -> list[str]:
    """Minimal stdlib resolver. A/AAAA via getaddrinfo; TXT/MX via DNS wire
    format to the first nameserver in /etc/resolv.conf. [] on any failure."""
    rdtype = rdtype.upper()
    try:
        if rdtype in ("A", "AAAA"):
            family = socket.AF_INET if rdtype == "A" else socket.AF_INET6
            return sorted({ai[4][0] for ai in
                           socket.getaddrinfo(name, None, family)})
        return _dns_wire_query(name, rdtype)
    except OSError:
        return []


def _dns_wire_query(name: str, rdtype: str) -> list[str]:
    qtype = {"TXT": 16, "MX": 15, "CNAME": 5}[rdtype]
    server = "8.8.8.8"
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    server = line.split()[1]
                    break
    except OSError:
        pass
    tid = 0x5047
    flags = 0x0100
    qname = b"".join(struct.pack("B", len(p)) + p.encode()
                     for p in name.rstrip(".").split(".")) + b"\0"
    packet = struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0) + qname \
        + struct.pack(">HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(packet, (server, 53))
        reply, _ = sock.recvfrom(4096)
    _tid, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", reply[:12])
    pos = 12

    def skip_name(p: int) -> int:
        while reply[p] != 0:
            if reply[p] & 0xC0 == 0xC0:
                return p + 2
            p += reply[p] + 1
        return p + 1

    def read_name(p: int) -> tuple[str, int]:
        labels, jumped, end = [], False, p
        while reply[p] != 0:
            if reply[p] & 0xC0 == 0xC0:
                if not jumped:
                    end = p + 2
                p = struct.unpack(">H", reply[p:p + 2])[0] & 0x3FFF
                jumped = True
                continue
            ln = reply[p]
            labels.append(reply[p + 1:p + 1 + ln].decode("utf-8", "replace"))
            p += ln + 1
        return ".".join(labels), (end if jumped else p + 1)

    for _ in range(qd):
        pos = skip_name(pos) + 4
    out: list[str] = []
    for _ in range(an):
        pos = skip_name(pos)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        rdata = reply[pos:pos + rdlen]
        if rtype == 16:  # TXT: length-prefixed strings
            txt, i = "", 0
            while i < len(rdata):
                ln = rdata[i]
                txt += rdata[i + 1:i + 1 + ln].decode("utf-8", "replace")
                i += ln + 1
            out.append(txt)
        elif rtype == 15:  # MX
            host, _ = read_name(pos + 2)
            out.append(host)
        elif rtype == 5:
            host, _ = read_name(pos)
            out.append(host)
        pos += rdlen
    return out


# --------------------------------------------------------------------------- #
# SPF (RFC 7208 subset: ip4/ip6/a/mx/include/redirect/all + qualifiers)
# --------------------------------------------------------------------------- #
@dataclass
class AuthResult:
    mechanism: str
    result: str  # pass/fail/softfail/neutral/none/temperror/permerror/unverified
    domain: str = ""
    detail: str = ""


def _ip_in(ip: str, network: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False


def evaluate_spf(domain: str, client_ip: str, resolver=system_resolver,
                 _depth: int = 0, _lookups: list[int] | None = None) -> AuthResult:
    if _lookups is None:
        _lookups = [0]
    if _depth > 10 or _lookups[0] > 10:
        return AuthResult("spf", "permerror", domain, "lookup limit exceeded")
    records = [r for r in resolver(domain, "TXT") if r.lower().startswith("v=spf1")]
    if not records:
        return AuthResult("spf", "none", domain, "no SPF record")
    if len(records) > 1:
        return AuthResult("spf", "permerror", domain, "multiple SPF records")
    terms = records[0].split()[1:]
    redirect = None
    for term in terms:
        if term.lower().startswith("redirect="):
            redirect = term.split("=", 1)[1]
            continue
        qualifier = "+"
        body = term
        if body[:1] in "+-~?":
            qualifier, body = body[0], body[1:]
        name, _, arg = body.partition(":")
        name = name.lower()
        matched = False
        if name == "all":
            matched = True
        elif name in ("ip4", "ip6"):
            matched = _ip_in(client_ip, arg)
        elif name in ("a", "mx", "include", "exists"):
            _lookups[0] += 1
            target = arg or domain
            if name == "a":
                cidrs = target.split("/")
                ips = resolver(cidrs[0], "A") + resolver(cidrs[0], "AAAA")
                matched = any(_ip_in(client_ip, f"{ip}/{cidrs[1]}" if len(cidrs) > 1 else ip)
                              for ip in ips)
            elif name == "mx":
                matched = any(_ip_in(client_ip, ip)
                              for host in resolver(target, "MX")
                              for ip in resolver(host, "A"))
            elif name == "include":
                sub = evaluate_spf(target, client_ip, resolver, _depth + 1, _lookups)
                matched = sub.result == "pass"
            elif name == "exists":
                matched = bool(resolver(target, "A"))
        else:
            continue  # unknown mechanism ignored per RFC
        if matched:
            result = {"+": "pass", "-": "fail", "~": "softfail",
                      "?": "neutral"}[qualifier]
            return AuthResult("spf", result, domain, f"matched {term}")
    if redirect:
        _lookups[0] += 1
        return evaluate_spf(redirect, client_ip, resolver, _depth + 1, _lookups)
    return AuthResult("spf", "neutral", domain, "no mechanism matched")


# --------------------------------------------------------------------------- #
# DKIM (RFC 6376): parse, body hash, header hash, RSA verify when possible
# --------------------------------------------------------------------------- #
def parse_dkim_signature(header: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in header.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = re.sub(r"\s+", "", v.strip()) \
                if k.strip().lower() in ("b", "bh") else v.strip()
    return tags


def _canon_body(body: bytes, mode: str) -> bytes:
    text = body.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    lines = text.split(b"\n")
    if mode == "relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", ln).rstrip(b" \t") for ln in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    return b"\r\n".join(lines) + b"\r\n" if lines else b""


def _canon_header(name: str, value: str, mode: str) -> bytes:
    if mode == "relaxed":
        name = name.strip().lower()
        value = re.sub(r"[ \t]+", " ", value.replace("\r\n", "").replace("\n", "")).strip()
        return f"{name}:{value}\r\n".encode()
    return f"{name}: {value}\r\n".encode()


def _split_message(data: bytes) -> tuple[list[tuple[str, str]], bytes]:
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = data.partition(b"\n\n")
    headers: list[tuple[str, str]] = []
    current: list[str] = []
    for line in head.decode("utf-8", "replace").splitlines():
        if line[:1] in (" ", "\t") and current:
            current.append(line)
        else:
            if current:
                joined = "\r\n".join(current)
                n, _, v = joined.partition(":")
                headers.append((n.strip(), v.strip()))
            current = [line]
    if current:
        joined = "\r\n".join(current)
        n, _, v = joined.partition(":")
        headers.append((n.strip(), v.strip()))
    return headers, body


def verify_dkim(data: bytes, resolver=system_resolver) -> AuthResult:
    headers, body = _split_message(data)
    sig_headers = [v for n, v in headers if n.lower() == "dkim-signature"]
    if not sig_headers:
        return AuthResult("dkim", "none", "", "no DKIM-Signature header")
    tags = parse_dkim_signature(sig_headers[0])
    domain, selector = tags.get("d", ""), tags.get("s", "")
    algo = tags.get("a", "rsa-sha256").lower()
    canon = tags.get("c", "simple/simple").lower()
    h_mode, _, b_mode = canon.partition("/")
    b_mode = b_mode or "simple"
    hash_name = "sha256" if "sha256" in algo else "sha1"
    body_canon = _canon_body(body, b_mode)
    length = tags.get("l")
    if length and length.isdigit():
        body_canon = body_canon[:int(length)]
    bh = base64.b64encode(
        hashlib.new(hash_name, body_canon).digest()).decode()
    if bh != tags.get("bh", ""):
        return AuthResult("dkim", "fail", domain, "body hash mismatch")
    # Rebuild signed header block (bottom-up selection per RFC 6376 §5.4).
    signed_names = [n.strip().lower() for n in tags.get("h", "").split(":") if n.strip()]
    pool = list(headers)
    block = b""
    for name in signed_names:
        for idx in range(len(pool) - 1, -1, -1):
            if pool[idx][0].lower() == name:
                block += _canon_header(pool[idx][0], pool[idx][1], h_mode)
                del pool[idx]
                break
    sig_value = re.sub(r"(?i)(;\s*b=)[^;]*", r"\1", sig_headers[0])
    block += _canon_header("DKIM-Signature", sig_value, h_mode).rstrip(b"\r\n")
    # Public key lookup.
    records = resolver(f"{selector}._domainkey.{domain}", "TXT")
    key_b64 = ""
    for rec in records:
        m = re.search(r"(?:^|;)\s*p=([^;]*)", rec)
        if m:
            key_b64 = re.sub(r"\s+", "", m.group(1))
    if not key_b64:
        return AuthResult("dkim", "temperror", domain,
                          "body hash ok; no public key found")
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        return AuthResult("dkim", "unverified", domain,
                          "body hash ok; cryptography not installed for RSA verify")
    try:
        pub = serialization.load_der_public_key(base64.b64decode(key_b64))
        pub.verify(base64.b64decode(tags.get("b", "")), block,  # type: ignore[attr-defined]
                   padding.PKCS1v15(),
                   hashes.SHA256() if hash_name == "sha256" else hashes.SHA1())
        return AuthResult("dkim", "pass", domain, f"selector {selector}")
    except Exception as exc:  # noqa: BLE001
        return AuthResult("dkim", "fail", domain,
                          f"signature verify failed: {type(exc).__name__}")


# --------------------------------------------------------------------------- #
# DMARC (RFC 7489): policy parse, alignment, disposition
# --------------------------------------------------------------------------- #
def _org_domain(domain: str) -> str:
    parts = domain.lower().rstrip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("gov", "co", "com", "org", "net", "ac") \
            and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def _aligned(auth_domain: str, from_domain: str, mode: str) -> bool:
    if not auth_domain or not from_domain:
        return False
    if mode == "s":
        return auth_domain.lower() == from_domain.lower()
    return _org_domain(auth_domain) == _org_domain(from_domain)


def evaluate_dmarc(from_domain: str, spf: AuthResult, dkim: AuthResult,
                   resolver=system_resolver) -> AuthResult:
    records = [r for r in resolver(f"_dmarc.{from_domain}", "TXT")
               if r.lower().startswith("v=dmarc1")]
    policy_domain = from_domain
    if not records and _org_domain(from_domain) != from_domain:
        policy_domain = _org_domain(from_domain)
        records = [r for r in resolver(f"_dmarc.{policy_domain}", "TXT")
                   if r.lower().startswith("v=dmarc1")]
    if not records:
        return AuthResult("dmarc", "none", from_domain, "no DMARC record")
    tags = {}
    for part in records[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip().lower()
    policy = tags.get("p", "none")
    if policy_domain != from_domain and "sp" in tags:
        policy = tags["sp"]
    aspf, adkim = tags.get("aspf", "r"), tags.get("adkim", "r")
    spf_ok = spf.result == "pass" and _aligned(spf.domain, from_domain, aspf)
    dkim_ok = dkim.result == "pass" and _aligned(dkim.domain, from_domain, adkim)
    if spf_ok or dkim_ok:
        return AuthResult("dmarc", "pass", from_domain,
                          f"aligned via {'spf' if spf_ok else 'dkim'}; policy={policy}")
    return AuthResult("dmarc", "fail", from_domain,
                      f"no aligned pass; disposition={policy}")


def authenticate(data: bytes, client_ip: str = "",
                 resolver=system_resolver) -> dict:
    """Full SPF+DKIM+DMARC evaluation for a raw message."""
    inv = parse_mime(data)
    from_header = (inv.headers.get("From") or [""])[0]
    from_domain = parseaddr(from_header)[1].rpartition("@")[2].lower()
    return_path = (inv.headers.get("Return-Path") or [""])[0]
    spf_domain = parseaddr(return_path)[1].rpartition("@")[2].lower() or from_domain
    spf = (evaluate_spf(spf_domain, client_ip, resolver) if client_ip
           else AuthResult("spf", "none", spf_domain, "no client IP supplied"))
    dkim = verify_dkim(data, resolver)
    dmarc = evaluate_dmarc(from_domain, spf, dkim, resolver) if from_domain \
        else AuthResult("dmarc", "none", "", "no From domain")
    return {"from_domain": from_domain, "spf": spf.__dict__,
            "dkim": dkim.__dict__, "dmarc": dmarc.__dict__,
            "parts": len(inv.parts), "attachments": len(inv.attachments)}
