"""Command-line interface for jwtdoctor."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jwtdoctor import __version__
from jwtdoctor.core import Report, check, describe_delta

_HEADER_ORDER = ("alg", "typ", "kid")
_CLAIM_ORDER = ("iss", "sub", "aud", "exp", "iat", "nbf", "jti")
_TIME_CLAIMS = ("exp", "iat", "nbf")


def _ordered(data: dict[str, Any], preferred: tuple[str, ...]) -> list[str]:
    first = [key for key in preferred if key in data]
    rest = sorted(key for key in data if key not in preferred)
    return first + rest


def _render_value(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= 80 else text[:77] + "..."


def _render_time(value: Any, now: float, lang: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return _render_value(value)
    try:
        stamp = datetime.fromtimestamp(value, tz=timezone.utc)
        when = stamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return f"{value} (out of range)"
    return f"{value} ({when}, {describe_delta(value - now, lang)})"


def _signature_line(report: Report, lang: str) -> str:
    alg = (report.header or {}).get("alg")
    if report.signature_status == "valid":
        return (
            f"Tanda tangan: VALID ({alg}, diverifikasi dengan secret)"
            if lang == "id"
            else f"Signature: VALID ({alg}, verified with the secret)"
        )
    if report.signature_status == "invalid":
        return (
            "Tanda tangan: TIDAK VALID (tidak cocok dengan secret)"
            if lang == "id"
            else "Signature: INVALID (does not match the secret)"
        )
    if report.signature_status == "unsupported":
        return (
            f"Tanda tangan: tidak bisa diverifikasi untuk alg {alg!r} dengan secret"
            if lang == "id"
            else f"Signature: cannot verify alg {alg!r} with a secret"
        )
    return (
        "Tanda tangan: TIDAK diverifikasi (hanya didekode; pakai --secret "
        "untuk HS256/384/512)"
        if lang == "id"
        else "Signature: NOT verified (decoded only; use --secret for "
        "HS256/384/512)"
    )


def _print_human(report: Report, now: float, lang: str) -> None:
    if report.header is not None:
        print("Header")
        for key in _ordered(report.header, _HEADER_ORDER):
            print(f"  {key}: {_render_value(report.header[key])}")
    if report.payload is not None:
        print("Klaim" if lang == "id" else "Claims")
        for key in _ordered(report.payload, _CLAIM_ORDER):
            value = report.payload[key]
            shown = (
                _render_time(value, now, lang)
                if key in _TIME_CLAIMS
                else _render_value(value)
            )
            print(f"  {key}: {shown}")
    if report.header is not None:
        print(_signature_line(report, lang))

    print("\nTemuan" if lang == "id" else "\nFindings")
    if not report.issues:
        print(
            "  Tidak ada masalah ditemukan."
            if lang == "id"
            else "  No problems found."
        )
    marks = {"error": "ERROR", "warning": "WARN ", "info": "INFO "}
    for issue in report.issues:
        print(f"  {marks[issue.level]} {issue.code}: {issue.message(lang)}")

    if lang == "id":
        print(
            f"\nSkor {report.score}/100 — {len(report.errors)} error, "
            f"{len(report.warnings)} peringatan, {len(report.infos)} info."
        )
    else:
        def plural(count: int, word: str) -> str:
            return f"{count} {word}" if count == 1 else f"{count} {word}s"

        print(
            f"\nScore {report.score}/100 — {plural(len(report.errors), 'error')}, "
            f"{plural(len(report.warnings), 'warning')}, "
            f"{len(report.infos)} info."
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jwtdoctor",
        description="Diagnose a JWT locally: expiry, alg, claims, sensitive "
        "data. The token never leaves your machine and is never printed. "
        "Decoding is not verification unless --secret is given. "
        "Exit codes: 0 = no errors, 1 = problems found, "
        "2 = usage error or malformed token.",
    )
    parser.add_argument(
        "token", nargs="?",
        help="the JWT to check, or '-' to read it from stdin "
        "(default: read stdin when piped)",
    )
    parser.add_argument(
        "--file", metavar="FILE", help="read the token from this file instead"
    )
    parser.add_argument(
        "--secret", metavar="SECRET",
        help="verify an HS256/384/512 signature with this secret "
        "(visible in shell history; prefer --secret-env)",
    )
    parser.add_argument(
        "--secret-env", metavar="VAR",
        help="verify using the secret stored in environment variable VAR",
    )
    parser.add_argument(
        "--now", type=float, metavar="EPOCH",
        help="judge expiry as of this epoch time instead of now",
    )
    parser.add_argument(
        "--lang", choices=["en", "id"], default="en",
        help="report language: English (en) or Indonesian (id)",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--version", action="version", version=f"jwtdoctor {__version__}")
    args = parser.parse_args(argv)

    if args.file and args.token:
        parser.error("give the token either as an argument or with --file, not both")
    if args.secret and args.secret_env:
        parser.error("give either --secret or --secret-env, not both")

    try:
        if args.file:
            token = Path(args.file).read_text(encoding="utf-8")
        elif args.token and args.token != "-":
            token = args.token
        elif args.token == "-" or not sys.stdin.isatty():
            token = sys.stdin.read()
        else:
            parser.error("no token given (pass it, pipe it, or use --file)")
            return 2  # pragma: no cover - parser.error exits
    except OSError as exc:
        print(f"jwtdoctor: {exc}", file=sys.stderr)
        return 2

    secret = args.secret
    if args.secret_env:
        secret = os.environ.get(args.secret_env)
        if secret is None:
            print(
                f"jwtdoctor: environment variable {args.secret_env} is not set",
                file=sys.stderr,
            )
            return 2

    now = time.time() if args.now is None else args.now
    report = check(token, now=now, secret=secret)

    if args.json:
        print(json.dumps({
            "score": report.score,
            "malformed": report.malformed,
            "header": report.header,
            "payload": report.payload,
            "signature": report.signature_status,
            "issues": [
                {"level": i.level, "code": i.code, "message": i.message(args.lang)}
                for i in report.issues
            ],
        }, indent=2, ensure_ascii=False))
    else:
        _print_human(report, now, args.lang)

    if report.malformed:
        return 2
    return 1 if report.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
