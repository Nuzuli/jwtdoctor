# Changelog

## 0.1.0 — 2026-12-15

- First release: local JWT diagnosis with a 0–100 health score —
  malformed structure, `alg: none`, empty signature, expired / not-yet-valid
  / long-lived tokens, future `iat`, missing standard claims, and
  sensitive-looking claims (values always redacted, token never printed).
- Optional HS256/384/512 signature verification via `--secret` /
  `--secret-env`; without it, reports state clearly that the token was
  only decoded, not verified.
- English and Indonesian reports (`--lang id`), `--json` output,
  stdin/`--file` input, `--now` for judging expiry as of another moment,
  CI-friendly exit codes (0 ok, 1 problems, 2 usage/malformed).
