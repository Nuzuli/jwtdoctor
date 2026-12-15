from conftest import NOW, b64, make_token

from jwtdoctor.core import REDACTED, check


def codes(report):
    return [issue.code for issue in report.issues]


def test_healthy_token_scores_100():
    report = check(make_token(), now=NOW)
    assert report.issues == []
    assert report.score == 100
    assert report.malformed is False
    assert report.signature_status == "not-checked"
    assert report.payload["sub"] == "user-123"


def test_expired_token_is_error_with_age():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW - 4 * 86400, "exp": NOW - 3 * 86400,
    })
    report = check(token, now=NOW)
    assert "expired" in codes(report)
    assert "3 days ago" in report.errors[0].message_en
    assert "3 hari lalu" in report.errors[0].message_id
    assert report.score == 80


def test_expiring_soon_is_info():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z", "iat": NOW - 60, "exp": NOW + 120,
    })
    report = check(token, now=NOW)
    assert codes(report) == ["expiring-soon"]
    assert report.score == 99


def test_missing_exp_warns_never_expires():
    token = make_token(payload={"iss": "x", "sub": "y", "aud": "z", "iat": NOW - 60})
    report = check(token, now=NOW)
    assert "missing-exp" in codes(report)
    assert report.warnings


def test_long_lifetime_warns():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW - 86400, "exp": NOW + 90 * 86400,
    })
    report = check(token, now=NOW)
    assert "long-lifetime" in codes(report)


def test_alg_none_is_critical_error():
    token = make_token(header={"alg": "none", "typ": "JWT"}, secret=None)
    report = check(token, now=NOW)
    assert "alg-none" in codes(report)
    assert report.errors
    # empty signature is already covered by alg-none, not double-counted
    assert "empty-signature" not in codes(report)


def test_alg_none_case_variants_caught():
    for alg in ("None", "NONE", "nOnE"):
        token = make_token(header={"alg": alg, "typ": "JWT"}, secret=None)
        assert "alg-none" in codes(check(token, now=NOW))


def test_missing_and_unknown_alg():
    token = make_token(header={"typ": "JWT"}, signature="AAAA")
    assert "missing-alg" in codes(check(token, now=NOW))
    token = make_token(header={"alg": "HS999", "typ": "JWT"}, signature="AAAA")
    report = check(token, now=NOW)
    assert "unknown-alg" in codes(report)
    assert report.warnings and not report.errors


def test_typ_missing_and_unusual_are_info():
    token = make_token(header={"alg": "HS256"})
    assert "missing-typ" in codes(check(token, now=NOW))
    token = make_token(header={"alg": "HS256", "typ": "refresh"})
    assert "unusual-typ" in codes(check(token, now=NOW))
    token = make_token(header={"alg": "HS256", "typ": "at+jwt"})
    assert "unusual-typ" not in codes(check(token, now=NOW))


def test_kid_missing_only_for_asymmetric():
    token = make_token(header={"alg": "RS256", "typ": "JWT"}, signature="AAAA")
    assert "missing-kid" in codes(check(token, now=NOW))
    token = make_token(header={"alg": "RS256", "typ": "JWT", "kid": "key-1"},
                       signature="AAAA")
    assert "missing-kid" not in codes(check(token, now=NOW))
    assert "missing-kid" not in codes(check(make_token(), now=NOW))  # HS256


def test_empty_signature_with_real_alg_is_error():
    token = make_token(secret=None)
    report = check(token, now=NOW)
    assert "empty-signature" in codes(report)
    assert report.errors


def test_malformed_variants_score_zero():
    cases = {
        "": "empty-token",
        "   ": "empty-token",
        "onlyonepart": "malformed-parts",
        "two.parts": "malformed-parts",
        "a.b.c.d": "malformed-parts",
        "!!!.e30.AAAA": "malformed-header",
        f"{b64(b'not json')}.e30.AAAA": "malformed-header",
        f"{b64(b'[1, 2]')}.e30.AAAA": "malformed-header",
        "e30.!!!.AAAA": "malformed-payload",
        f"e30.{b64(b'123')}.AAAA": "malformed-payload",
    }
    for token, code in cases.items():
        report = check(token, now=NOW)
        assert report.malformed is True, token
        assert report.score == 0, token
        assert code in codes(report), token


def test_malformed_signature_encoding():
    token = make_token(signature="!!!not-base64!!!")
    report = check(token, now=NOW)
    assert "malformed-signature" in codes(report)
    assert report.malformed is False  # header/payload still readable


def test_future_nbf_and_iat():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW + 3600, "nbf": NOW + 7200, "exp": NOW + 86400,
    })
    report = check(token, now=NOW)
    assert "not-yet-valid" in codes(report)
    assert "iat-in-future" in codes(report)
    assert report.errors  # nbf is an error, iat a warning


def test_iat_and_nbf_after_exp():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW + 7200, "nbf": NOW + 7200, "exp": NOW + 3600,
    })
    report = check(token, now=NOW)
    assert "iat-after-exp" in codes(report)
    assert "nbf-after-exp" in codes(report)


def test_non_numeric_time_claim_warns():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z", "exp": "tomorrow",
    })
    report = check(token, now=NOW)
    assert "invalid-time-claim" in codes(report)
    assert "expired" not in codes(report)


def test_missing_standard_claims_combined_info():
    token = make_token(payload={"iat": NOW - 60, "exp": NOW + 3600})
    report = check(token, now=NOW)
    assert codes(report) == ["missing-claims"]
    message = report.infos[0].message_en
    assert "'iss'" in message and "'sub'" in message and "'aud'" in message


def test_sensitive_claims_redacted_and_warned():
    token = make_token(payload={
        "iss": "x", "sub": "y", "aud": "z",
        "iat": NOW - 60, "exp": NOW + 3600,
        "password": "hunter2-do-not-print",
        "profile": {"api_key": "sk-live-do-not-print", "name": "Joni"},
    })
    report = check(token, now=NOW)
    assert codes(report).count("sensitive-claim") == 2
    assert report.payload["password"] == REDACTED
    assert report.payload["profile"]["api_key"] == REDACTED
    assert report.payload["profile"]["name"] == "Joni"
    everything = str(report.payload) + " ".join(
        i.message_en + i.message_id for i in report.issues
    )
    assert "hunter2" not in everything
    assert "sk-live" not in everything


def test_bearer_prefix_stripped():
    report = check(f"Bearer {make_token()}", now=NOW)
    assert codes(report) == ["bearer-prefix"]
    assert report.payload["sub"] == "user-123"


def test_hs256_verify_good_and_bad_secret():
    token = make_token()
    good = check(token, now=NOW, secret="dummy-secret-for-tests")
    assert good.signature_status == "valid"
    assert good.issues == []

    bad = check(token, now=NOW, secret="wrong-secret")
    assert bad.signature_status == "invalid"
    assert "invalid-signature" in codes(bad)
    assert "wrong-secret" not in bad.errors[0].message_en


def test_hs384_and_hs512_verify():
    for alg in ("HS384", "HS512"):
        token = make_token(header={"alg": alg, "typ": "JWT"})
        report = check(token, now=NOW, secret="dummy-secret-for-tests")
        assert report.signature_status == "valid", alg


def test_tampered_payload_fails_verification():
    head, _body, sig = make_token().split(".")
    forged_body = b64(b'{"sub": "admin", "exp": 9999999999}')
    report = check(f"{head}.{forged_body}.{sig}", now=NOW,
                   secret="dummy-secret-for-tests")
    assert report.signature_status == "invalid"


def test_verify_unsupported_alg():
    token = make_token(header={"alg": "RS256", "typ": "JWT", "kid": "k"},
                       signature="AAAA")
    report = check(token, now=NOW, secret="whatever")
    assert report.signature_status == "unsupported"
    assert "verify-unsupported" in codes(report)


def test_verify_with_empty_signature_is_invalid():
    token = make_token(secret=None)
    report = check(token, now=NOW, secret="dummy-secret-for-tests")
    assert report.signature_status == "invalid"
    assert "invalid-signature" in codes(report)


def test_score_never_negative():
    token = make_token(
        header={"alg": "none"},
        payload={"password": "x", "nbf": NOW + 99999, "exp": NOW - 99999},
        secret=None,
    )
    report = check(token, now=NOW)
    assert report.score >= 0
