# jwtdoctor

Diagnose a JWT in your terminal instead of pasting it into a random
website. Zero dependencies, fully offline — **the token never leaves your
machine, is never printed back, and sensitive claim values are redacted**
in every report.

```bash
pip install jwtdoctor-py
jwtdoctor <token>                 # check a token
echo "$TOKEN" | jwtdoctor         # or pipe it (keeps it out of shell history)
jwtdoctor --file token.txt        # or read it from a file
jwtdoctor <token> --lang id       # report in Indonesian
jwtdoctor <token> --json          # machine-readable, for CI
```

> **Decoding is not verification.** By default jwtdoctor only decodes the
> header and payload and checks them for problems — it does **not** prove
> the token is authentic, and it says so in every report. For
> HS256/HS384/HS512 you can verify the signature with
> `--secret-env JWT_SECRET` (preferred) or `--secret <secret>`.

## Example

A dummy demo token (expired, with a `password` claim inside — a real
mistake this tool catches):

```console
$ jwtdoctor eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJzdWIiOiAidXNlci0xMjMiLCAibmFtZSI6ICJEZW1vIFVzZXIiLCAicGFzc3dvcmQiOiAiZHVtbXktcGFzc3dvcmQiLCAiaWF0IjogMTc5Njc3NDQwMCwgImV4cCI6IDE3OTY4NjA4MDB9.3EUQwZBPMp9VhyHxIUHySXJCuOARHJVFyI2r8LlylaE
Header
  alg: "HS256"
  typ: "JWT"
Claims
  sub: "user-123"
  exp: 1796860800 (2026-12-10 00:00:00 UTC, 5 days ago)
  iat: 1796774400 (2026-12-09 00:00:00 UTC, 6 days ago)
  name: "Demo User"
  password: "[redacted]"
Signature: NOT verified (decoded only; use --secret for HS256/384/512)

Findings
  ERROR expired: token expired 5 days ago
  INFO  missing-claims: missing standard claim(s): 'iss', 'aud'
  WARN  sensitive-claim: payload contains a sensitive-looking claim 'password': JWT payloads are only encoded, anyone holding the token can read it (value redacted here)

Score 74/100 — 1 error, 1 warning, 1 info.
```

The same report in Indonesian (`--lang id`), tail shown:

```console
$ jwtdoctor <token> --lang id
...
Temuan
  ERROR expired: token sudah kedaluwarsa 5 hari lalu
  INFO  missing-claims: klaim standar yang tidak ada: 'iss', 'aud'
  WARN  sensitive-claim: payload mengandung klaim sensitif 'password': payload JWT hanya dienkode, siapa pun yang memegang token bisa membacanya (nilai disembunyikan di sini)

Skor 74/100 — 1 error, 1 peringatan, 1 info.
```

And as JSON, with the HS256 signature verified against the dummy secret:

```console
$ echo "$TOKEN" | jwtdoctor --secret dummy-secret --json
{
  "score": 74,
  "malformed": false,
  "header": {
    "alg": "HS256",
    "typ": "JWT"
  },
  "payload": {
    "sub": "user-123",
    "name": "Demo User",
    "password": "[redacted]",
    "iat": 1796774400,
    "exp": 1796860800
  },
  "signature": "valid",
  "issues": [
    {
      "level": "error",
      "code": "expired",
      "message": "token expired 5 days ago"
    },
    ...
  ]
}
```

## What it catches

Score starts at 100; each error costs 20, each warning 5, each info 1.
A token too malformed to decode scores 0.

| Level | Check |
|---|---|
| error | Not 3 dot-separated parts; header/payload not base64url JSON |
| error | `alg: none` (unsigned, forgeable), missing/invalid `alg` |
| error | Empty signature, or signature that is not valid base64url |
| error | Expired (says how long ago), `nbf` in the future (not yet valid) |
| error | `iat`/`nbf` after `exp` — the token can never be valid |
| error | Signature does not match `--secret`, or alg can't use a secret |
| warning | No `exp` — the token never expires |
| warning | Lifetime over 30 days; `iat` in the future; non-numeric time claims |
| warning | Unknown/non-standard `alg` |
| warning | Sensitive-looking claims (`password`, `api_key`, `secret`, …) in the payload — values always redacted |
| info | Expiring within 5 minutes; missing `iss`/`sub`/`aud` |
| info | Missing/unusual `typ`; missing `kid` on asymmetric algorithms |
| info | `Bearer ` prefix (stripped before checking) |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Decoded, no errors (warnings/info may still be reported) |
| `1` | Problems found (expired, `alg: none`, bad signature, …) |
| `2` | Usage error, unreadable file, or malformed token |

```bash
echo "$TOKEN" | jwtdoctor || echo "token has problems"
```

## Python API

```python
from jwtdoctor import check

report = check(token)                     # decode + diagnose
report = check(token, secret="...")       # also verify HS256/384/512
print(report.score, report.signature_status)
print([issue.code for issue in report.errors])
```

`check()` also accepts `now=<epoch>` to judge a token as of another
moment (the CLI exposes this as `--now`).

## License

MIT — Zainal Nuzuli
