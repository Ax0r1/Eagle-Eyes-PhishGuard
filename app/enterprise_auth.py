"""Enterprise authentication: OIDC / JWT bearer tokens (optional path).

Alongside API keys (``app.security``), deployments may accept JWT access
tokens issued by an enterprise identity provider (Entra ID, Okta,
Keycloak, ...). Configuration is environment-only; no secrets in code:

- ``OIDC_ISSUER``      expected ``iss`` claim (also enables the path)
- ``OIDC_AUDIENCE``    expected ``aud`` claim
- ``JWKS_URL``         JWKS endpoint for RS256 keys
                       (default ``$OIDC_ISSUER/.well-known/jwks.json``;
                       set explicitly for providers whose JWKS lives
                       elsewhere, e.g. Entra ID / Keycloak)
- ``OIDC_HS256_SECRET`` shared secret for HS256 (symmetric) tokens
- ``OIDC_ROLE_CLAIM``  claim carrying roles/groups (default: check
                       ``roles``, then ``groups``, then ``role``)
- ``OIDC_ORG_CLAIM``   claim carrying the tenant/org id
                       (default: ``org_id``, then ``org``, then ``tid``)
- ``OIDC_ROLE_MAP``    ``idp-value=role,...`` mapping onto
                       viewer/analyst/admin (default: substring match
                       admin > analyst > viewer; unmapped -> viewer)

RS256 verification needs the optional ``cryptography`` package; without
it RS256 tokens are rejected with an explicit error, never accepted.
HS256 is stdlib-only. Token contents are never logged.

Honesty: this module is unit-tested with locally minted HS256 tokens;
it has not been live-tested against a real IdP in this environment.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.request
from typing import Any

ROLES = ("viewer", "analyst", "admin")
_ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}
_JWKS_CACHE: dict[str, tuple[float, dict]] = {}
_JWKS_TTL = 3600.0


class AuthError(Exception):
    """Token presented but invalid/unverifiable. Message is safe to show."""


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def oidc_configured() -> bool:
    return bool(os.environ.get("OIDC_ISSUER")
                or os.environ.get("OIDC_HS256_SECRET"))


def auth_status() -> dict:
    """Public status; never returns secret material."""
    try:
        import cryptography  # noqa: F401
        rs256 = "available"
    except ImportError:
        rs256 = "unavailable: cryptography package not installed"
    return {
        "oidc_configured": oidc_configured(),
        "issuer": os.environ.get("OIDC_ISSUER") or None,
        "audience_configured": bool(os.environ.get("OIDC_AUDIENCE")),
        "hs256_configured": bool(os.environ.get("OIDC_HS256_SECRET")),
        "rs256": rs256,
        "live_idp_tested": False,
    }


def encode_hs256(claims: dict, secret: str,
                 header: dict | None = None) -> str:
    """Mint an HS256 token. For tests / local dev only."""
    head = {"alg": "HS256", "typ": "JWT", **(header or {})}
    signing = (f"{_b64url_encode(json.dumps(head).encode())}."
               f"{_b64url_encode(json.dumps(claims).encode())}")
    sig = hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()
    return f"{signing}.{_b64url_encode(sig)}"


def _fetch_jwks(url: str) -> dict:
    cached = _JWKS_CACHE.get(url)
    if cached and time.time() - cached[0] < _JWKS_TTL:
        return cached[1]
    request = urllib.request.Request(
        url, headers={"Accept": "application/json",
                      "User-Agent": "Eagle-Eyes-PhishGuard"})
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
        data = json.loads(response.read(1_000_000))
    _JWKS_CACHE[url] = (time.time(), data)
    return data


def _verify_rs256(signing_input: bytes, signature: bytes, kid: str | None,
                  jwks: dict | None) -> None:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError as exc:
        raise AuthError(
            "RS256 unavailable: cryptography package not installed") from exc
    if jwks is None:
        url = os.environ.get("JWKS_URL") or (
            os.environ["OIDC_ISSUER"].rstrip("/") + "/.well-known/jwks.json"
            if os.environ.get("OIDC_ISSUER") else "")
        if not url:
            raise AuthError("RS256 token but no JWKS_URL/OIDC_ISSUER set")
        try:
            jwks = _fetch_jwks(url)
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"JWKS fetch failed: {type(exc).__name__}") from exc
    keys = [k for k in jwks.get("keys", [])
            if k.get("kty") == "RSA" and (not kid or k.get("kid") == kid)]
    if not keys:
        raise AuthError("no matching RSA key in JWKS")
    for jwk in keys:
        numbers = rsa.RSAPublicNumbers(
            int.from_bytes(_b64url_decode(jwk["e"]), "big"),
            int.from_bytes(_b64url_decode(jwk["n"]), "big"))
        try:
            numbers.public_key().verify(
                signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return
        except InvalidSignature:
            continue
    raise AuthError("RS256 signature verification failed")


def map_role(claims: dict) -> str:
    """Map IdP role/group claim values onto viewer/analyst/admin."""
    claim = os.environ.get("OIDC_ROLE_CLAIM", "")
    values: list[str] = []
    for name in ([claim] if claim else ["roles", "groups", "role"]):
        raw = claims.get(name)
        if isinstance(raw, list):
            values += [str(v) for v in raw]
        elif raw:
            values += str(raw).replace(",", " ").split()
        if values:
            break
    mapping: dict[str, str] = {}
    for pair in os.environ.get("OIDC_ROLE_MAP", "").split(","):
        if "=" in pair:
            src, dst = pair.split("=", 1)
            if dst.strip().lower() in ROLES:
                mapping[src.strip().lower()] = dst.strip().lower()
    best = "viewer"  # authenticated but unmapped: least privilege
    for value in values:
        lowered = value.lower()
        role = mapping.get(lowered)
        if role is None:
            role = next((r for r in ("admin", "analyst", "viewer")
                         if r in lowered), None)
        if role and _ROLE_RANK[role] > _ROLE_RANK[best]:
            best = role
    return best


def map_org(claims: dict) -> str | None:
    claim = os.environ.get("OIDC_ORG_CLAIM", "")
    for name in ([claim] if claim else ["org_id", "org", "tid"]):
        value = claims.get(name)
        if value:
            return str(value)
    return None


def validate_token(token: str, *, secret: str | None = None,
                   jwks: dict | None = None,
                   now: float | None = None) -> dict[str, Any]:
    """Validate a JWT; return {role, org, subject, claims} or raise."""
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError("malformed token")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except Exception as exc:  # noqa: BLE001
        raise AuthError("malformed token encoding") from exc
    alg = str(header.get("alg", ""))
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    if alg == "HS256":
        key = secret if secret is not None else os.environ.get(
            "OIDC_HS256_SECRET", "")
        if not key:
            raise AuthError("HS256 token but OIDC_HS256_SECRET not set")
        expected = hmac.new(key.encode(), signing_input,
                            hashlib.sha256).digest()
        if not hmac.compare_digest(expected, signature):
            raise AuthError("HS256 signature verification failed")
    elif alg == "RS256":
        _verify_rs256(signing_input, signature, header.get("kid"), jwks)
    else:  # includes alg=none: never accepted
        raise AuthError(f"unsupported token alg: {alg or 'missing'}")

    now = time.time() if now is None else now
    if claims.get("exp") is not None and now >= float(claims["exp"]):
        raise AuthError("token expired")
    if claims.get("nbf") is not None and now < float(claims["nbf"]):
        raise AuthError("token not yet valid")
    issuer = os.environ.get("OIDC_ISSUER")
    if issuer and claims.get("iss") != issuer:
        raise AuthError("token issuer mismatch")
    audience = os.environ.get("OIDC_AUDIENCE")
    if audience:
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if audience not in audiences:
            raise AuthError("token audience mismatch")
    return {"role": map_role(claims), "org": map_org(claims),
            "subject": str(claims.get("sub", "")), "claims": claims}


def authenticate_bearer(authorization: str | None) -> dict | None:
    """Identity from an Authorization header.

    Returns None when no bearer token is presented (caller falls back
    to API keys); raises AuthError when one is presented but invalid,
    so a bad token can never silently downgrade to another path.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    return validate_token(authorization[7:].strip())
