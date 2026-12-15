"""Core checks for jwtdoctor: diagnose a JWT locally, without printing secrets.

Decoding is not verification: unless a secret is passed for HS256/384/512,
nothing here proves the token is authentic.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any

_KNOWN_ALGS = {
    "HS256", "HS384", "HS512",
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
    "EdDSA",
}
_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_ASYMMETRIC_ALGS = _KNOWN_ALGS - set(_HMAC_ALGS)
_SENSITIVE_HINTS = (
    "password", "passwd", "secret", "api_key", "apikey", "private_key",
    "credit_card", "card_number", "ssn", "access_token", "refresh_token",
)
REDACTED = "[redacted]"
_LONG_LIFETIME = 30 * 24 * 3600  # 30 days, in seconds
_EXPIRING_SOON = 300  # 5 minutes, in seconds


@dataclass
class Issue:
    level: str  # "error", "warning" or "info"
    code: str
    message_en: str
    message_id: str

    def message(self, lang: str) -> str:
        return self.message_id if lang == "id" else self.message_en


@dataclass
class Report:
    issues: list[Issue] = field(default_factory=list)
    header: dict[str, Any] | None = None
    payload: dict[str, Any] | None = None  # sensitive values already redacted
    malformed: bool = False
    # "not-checked", "valid", "invalid" or "unsupported"
    signature_status: str = "not-checked"

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "warning"]

    @property
    def infos(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "info"]

    @property
    def score(self) -> int:
        if self.malformed:
            return 0
        return max(
            0,
            100 - 20 * len(self.errors) - 5 * len(self.warnings) - len(self.infos),
        )


def _duration(seconds: float, lang: str) -> str:
    """Human duration like '3 days' / '3 hari' for a non-negative span."""
    total = int(abs(seconds))
    units = (
        (86400, "day", "days", "hari"),
        (3600, "hour", "hours", "jam"),
        (60, "minute", "minutes", "menit"),
        (1, "second", "seconds", "detik"),
    )
    for size, singular, plural, indonesian in units:
        if total >= size or size == 1:
            count = total // size
            if lang == "id":
                return f"{count} {indonesian}"
            return f"{count} {singular if count == 1 else plural}"
    return "0 seconds"  # pragma: no cover - the loop always returns


def describe_delta(seconds: float, lang: str) -> str:
    """Describe a signed offset from now: 'in 3 days', '3 hari lalu', ..."""
    if abs(seconds) < 1:
        return "sekarang" if lang == "id" else "now"
    span = _duration(seconds, lang)
    if lang == "id":
        return f"{span} lagi" if seconds > 0 else f"{span} lalu"
    return f"in {span}" if seconds > 0 else f"{span} ago"


def _is_sensitive(name: str) -> bool:
    lowered = name.lower()
    return any(hint in lowered for hint in _SENSITIVE_HINTS)


def _redact(value: Any, found: list[str]) -> Any:
    """Copy *value* with sensitive-looking keys redacted, collecting names."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if _is_sensitive(str(key)):
                if str(key) not in found:
                    found.append(str(key))
                out[key] = REDACTED
            else:
                out[key] = _redact(item, found)
        return out
    if isinstance(value, list):
        return [_redact(item, found) for item in value]
    return value


def _decode_segment(segment: str) -> bytes:
    """Decode one base64url segment, raising ValueError on bad input."""
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(str(exc)) from exc


def _decode_json_segment(segment: str) -> dict[str, Any]:
    """Decode a segment that must hold a JSON object."""
    raw = _decode_segment(segment)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("segment is not a JSON object")  # noqa: TRY004
    return data


def _numeric_claim(payload: dict[str, Any], name: str) -> float | None:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def check(
    token: str,
    now: float | None = None,
    secret: str | None = None,
) -> Report:
    """Diagnose *token*.

    *now* is epoch seconds (defaults to the current time); pass it in tests
    or to judge a token as of another moment. *secret*, when given, verifies
    an HS256/384/512 signature with a constant-time comparison. The token and
    the secret are never copied into the report.
    """
    report = Report()
    current = time.time() if now is None else now
    add = report.issues.append

    text = "".join(token.split())
    if text.lower().startswith("bearer"):
        text = text[len("bearer"):]
        add(Issue(
            "info", "bearer-prefix",
            "token had a 'Bearer ' prefix, which was stripped before checking",
            "token memiliki awalan 'Bearer ', sudah dibuang sebelum diperiksa",
        ))
    if not text:
        report.malformed = True
        add(Issue(
            "error", "empty-token",
            "no token given",
            "tidak ada token yang diberikan",
        ))
        return report

    parts = text.split(".")
    if len(parts) != 3:
        report.malformed = True
        add(Issue(
            "error", "malformed-parts",
            f"a JWT has 3 dot-separated parts (header.payload.signature), "
            f"this has {len(parts)}",
            f"JWT terdiri dari 3 bagian dipisah titik "
            f"(header.payload.signature), token ini punya {len(parts)}",
        ))
        return report
    header_segment, payload_segment, signature_segment = parts

    try:
        header = _decode_json_segment(header_segment)
    except ValueError:
        report.malformed = True
        add(Issue(
            "error", "malformed-header",
            "header is not valid base64url-encoded JSON",
            "header bukan JSON base64url yang valid",
        ))
        return report
    report.header = header

    try:
        payload = _decode_json_segment(payload_segment)
    except ValueError:
        report.malformed = True
        add(Issue(
            "error", "malformed-payload",
            "payload is not valid base64url-encoded JSON",
            "payload bukan JSON base64url yang valid",
        ))
        return report

    sensitive_names: list[str] = []
    report.payload = _redact(payload, sensitive_names)

    # --- header checks -------------------------------------------------
    alg = header.get("alg")
    if alg is None:
        add(Issue(
            "error", "missing-alg",
            "header has no 'alg': verifiers cannot tell how it was signed",
            "header tidak punya 'alg': pemeriksa tidak tahu cara token ditandatangani",
        ))
    elif not isinstance(alg, str):
        add(Issue(
            "error", "invalid-alg",
            "'alg' is not a string",
            "'alg' bukan string",
        ))
        alg = None
    elif alg.lower() == "none":
        add(Issue(
            "error", "alg-none",
            "alg is 'none': the token is unsigned and anyone can forge it; "
            "a server that accepts it is wide open",
            "alg adalah 'none': token tidak ditandatangani dan siapa pun bisa "
            "memalsukannya; server yang menerimanya sangat rentan",
        ))
    elif alg not in _KNOWN_ALGS:
        add(Issue(
            "warning", "unknown-alg",
            f"alg {alg!r} is not a standard JWT algorithm",
            f"alg {alg!r} bukan algoritma JWT standar",
        ))

    typ = header.get("typ")
    if typ is None:
        add(Issue(
            "info", "missing-typ",
            "header has no 'typ' (usually 'JWT')",
            "header tidak punya 'typ' (biasanya 'JWT')",
        ))
    elif not isinstance(typ, str) or typ.lower() not in ("jwt", "at+jwt"):
        add(Issue(
            "info", "unusual-typ",
            f"typ is {typ!r}, not 'JWT'",
            f"typ adalah {typ!r}, bukan 'JWT'",
        ))

    if isinstance(alg, str) and alg in _ASYMMETRIC_ALGS and "kid" not in header:
        add(Issue(
            "info", "missing-kid",
            "no 'kid' header: verifiers must guess which key signed this",
            "tidak ada header 'kid': pemeriksa harus menebak kunci mana yang dipakai",
        ))

    # --- signature presence --------------------------------------------
    signature_bytes: bytes | None = None
    if not signature_segment:
        if not (isinstance(alg, str) and alg.lower() == "none"):
            add(Issue(
                "error", "empty-signature",
                "signature part is empty: the token is unsigned",
                "bagian signature kosong: token tidak ditandatangani",
            ))
    else:
        try:
            signature_bytes = _decode_segment(signature_segment)
        except ValueError:
            add(Issue(
                "error", "malformed-signature",
                "signature is not valid base64url",
                "signature bukan base64url yang valid",
            ))

    # --- time claims -----------------------------------------------------
    exp = _numeric_claim(payload, "exp")
    iat = _numeric_claim(payload, "iat")
    nbf = _numeric_claim(payload, "nbf")
    for name in ("exp", "iat", "nbf"):
        if name in payload and _numeric_claim(payload, name) is None:
            add(Issue(
                "warning", "invalid-time-claim",
                f"'{name}' is present but is not a number (epoch seconds expected)",
                f"'{name}' ada tapi bukan angka (seharusnya epoch detik)",
            ))

    if "exp" not in payload:
        add(Issue(
            "warning", "missing-exp",
            "no 'exp' claim: this token never expires",
            "tidak ada klaim 'exp': token ini tidak pernah kedaluwarsa",
        ))
    elif exp is not None:
        if exp <= current:
            add(Issue(
                "error", "expired",
                f"token expired {_duration(current - exp, 'en')} ago",
                f"token sudah kedaluwarsa {_duration(current - exp, 'id')} lalu",
            ))
        elif exp - current <= _EXPIRING_SOON:
            add(Issue(
                "info", "expiring-soon",
                f"token expires in {_duration(exp - current, 'en')}",
                f"token kedaluwarsa {_duration(exp - current, 'id')} lagi",
            ))

    if iat is not None and iat > current:
        add(Issue(
            "warning", "iat-in-future",
            f"'iat' is {_duration(iat - current, 'en')} in the future "
            "(clock skew, or a forged token)",
            f"'iat' berada {_duration(iat - current, 'id')} di masa depan "
            "(jam tidak sinkron, atau token palsu)",
        ))
    if nbf is not None and nbf > current:
        add(Issue(
            "error", "not-yet-valid",
            f"token is not valid yet: 'nbf' is "
            f"{_duration(nbf - current, 'en')} in the future",
            f"token belum berlaku: 'nbf' berada "
            f"{_duration(nbf - current, 'id')} di masa depan",
        ))
    if iat is not None and exp is not None and iat > exp:
        add(Issue(
            "error", "iat-after-exp",
            "'iat' is after 'exp': the token expired before it was issued",
            "'iat' setelah 'exp': token kedaluwarsa sebelum diterbitkan",
        ))
    if nbf is not None and exp is not None and nbf > exp:
        add(Issue(
            "error", "nbf-after-exp",
            "'nbf' is after 'exp': the token can never be valid",
            "'nbf' setelah 'exp': token tidak akan pernah berlaku",
        ))

    lifetime = None
    if iat is not None and exp is not None and exp > iat:
        lifetime = exp - iat
    elif exp is not None and exp > current:
        lifetime = exp - current
    if lifetime is not None and lifetime > _LONG_LIFETIME:
        add(Issue(
            "warning", "long-lifetime",
            f"token lifetime is {_duration(lifetime, 'en')}: long-lived "
            "tokens stay dangerous if leaked",
            f"masa berlaku token {_duration(lifetime, 'id')}: token berumur "
            "panjang tetap berbahaya jika bocor",
        ))

    # --- other claims ----------------------------------------------------
    missing = [name for name in ("iss", "sub", "aud") if name not in payload]
    if missing:
        joined = ", ".join(f"'{name}'" for name in missing)
        add(Issue(
            "info", "missing-claims",
            f"missing standard claim(s): {joined}",
            f"klaim standar yang tidak ada: {joined}",
        ))

    for name in sensitive_names:
        add(Issue(
            "warning", "sensitive-claim",
            f"payload contains a sensitive-looking claim {name!r}: JWT "
            "payloads are only encoded, anyone holding the token can read it "
            "(value redacted here)",
            f"payload mengandung klaim sensitif {name!r}: payload JWT hanya "
            "dienkode, siapa pun yang memegang token bisa membacanya "
            "(nilai disembunyikan di sini)",
        ))

    # --- optional signature verification ---------------------------------
    if secret is not None:
        if not (isinstance(alg, str) and alg in _HMAC_ALGS):
            report.signature_status = "unsupported"
            add(Issue(
                "error", "verify-unsupported",
                f"cannot verify alg {alg!r} with --secret: only HS256, "
                "HS384 and HS512 use a shared secret",
                f"alg {alg!r} tidak bisa diverifikasi dengan --secret: hanya "
                "HS256, HS384, dan HS512 yang memakai secret bersama",
            ))
        elif signature_bytes is None:
            report.signature_status = "invalid"
            add(Issue(
                "error", "invalid-signature",
                "signature does not match the secret (no usable signature)",
                "signature tidak cocok dengan secret (tidak ada signature yang bisa dipakai)",
            ))
        else:
            signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
            expected = hmac.new(
                secret.encode("utf-8"), signing_input, _HMAC_ALGS[alg]
            ).digest()
            if hmac.compare_digest(expected, signature_bytes):
                report.signature_status = "valid"
            else:
                report.signature_status = "invalid"
                add(Issue(
                    "error", "invalid-signature",
                    "signature does not match the secret: wrong secret, or "
                    "the token was tampered with",
                    "signature tidak cocok dengan secret: secret salah, atau "
                    "token sudah diubah",
                ))

    return report
