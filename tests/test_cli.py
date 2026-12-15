import io
import json

import pytest
from conftest import NOW, make_token

from jwtdoctor.cli import main

NOW_ARG = ["--now", str(NOW)]


def test_cli_healthy_exit_0(capsys):
    token = make_token()
    assert main([token, *NOW_ARG]) == 0
    out = capsys.readouterr().out
    assert "Score 100/100" in out
    assert "NOT verified" in out  # decoding is not verification, said out loud
    assert token not in out  # raw token is never echoed back


def test_cli_expired_exit_1(capsys):
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW - 7200, "exp": NOW - 3600,
    })
    assert main([token, *NOW_ARG]) == 1
    out = capsys.readouterr().out
    assert "ERROR expired" in out
    assert "1 hour ago" in out


def test_cli_malformed_exit_2(capsys):
    assert main(["not-a-jwt", *NOW_ARG]) == 2
    assert "Score 0/100" in capsys.readouterr().out


def test_cli_indonesian_report(capsys):
    token = make_token(payload={"iat": NOW - 7200, "exp": NOW - 3600})
    assert main([token, *NOW_ARG, "--lang", "id"]) == 1
    out = capsys.readouterr().out
    assert "Klaim" in out and "Temuan" in out and "Skor" in out
    assert "kedaluwarsa" in out
    assert "TIDAK diverifikasi" in out


def test_cli_json_output(capsys):
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW - 60, "exp": NOW + 3600, "password": "do-not-print-me",
    })
    assert main([token, *NOW_ARG, "--json"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["score"] == 95  # one warning: sensitive claim
    assert data["signature"] == "not-checked"
    assert data["payload"]["password"] == "[redacted]"
    assert data["issues"][0]["code"] == "sensitive-claim"
    assert "do-not-print-me" not in out
    assert token not in out


def test_cli_stdin_dash_and_piped(monkeypatch, capsys):
    token = make_token()
    monkeypatch.setattr("sys.stdin", io.StringIO(token + "\n"))
    assert main(["-", *NOW_ARG]) == 0
    assert "100/100" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO(token))
    assert main(NOW_ARG) == 0  # piped stdin, no positional token
    assert "100/100" in capsys.readouterr().out


def test_cli_file_input(tmp_path, capsys):
    token_file = tmp_path / "token.txt"
    token_file.write_text(make_token() + "\n", encoding="utf-8")
    assert main(["--file", str(token_file), *NOW_ARG]) == 0
    assert "100/100" in capsys.readouterr().out


def test_cli_missing_file_exit_2(tmp_path):
    assert main(["--file", str(tmp_path / "nope.txt")]) == 2


def test_cli_token_and_file_conflict_exit_2(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        main([make_token(), "--file", str(tmp_path / "t.txt")])
    assert excinfo.value.code == 2


def test_cli_secret_verify(capsys):
    token = make_token()
    assert main([token, *NOW_ARG, "--secret", "dummy-secret-for-tests"]) == 0
    assert "Signature: VALID" in capsys.readouterr().out

    assert main([token, *NOW_ARG, "--secret", "nope"]) == 1
    out = capsys.readouterr().out
    assert "Signature: INVALID" in out
    assert "nope" not in out  # secret never printed


def test_cli_secret_env(monkeypatch, capsys):
    monkeypatch.setenv("JWT_SECRET", "dummy-secret-for-tests")
    assert main([make_token(), *NOW_ARG, "--secret-env", "JWT_SECRET"]) == 0
    assert "VALID" in capsys.readouterr().out

    monkeypatch.delenv("JWT_SECRET")
    assert main([make_token(), *NOW_ARG, "--secret-env", "JWT_SECRET"]) == 2


def test_cli_human_readable_dates(capsys):
    assert main([make_token(), *NOW_ARG]) == 0
    out = capsys.readouterr().out
    assert "2023-11-14" in out  # NOW as a UTC date, not just epoch seconds
    assert "UTC" in out
