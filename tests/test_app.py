"""API tests for the Flask microservice.

Run with: ``pytest tests/test_app.py``
(requires presidio + the ``en_core_web_lg`` spaCy model).
"""

import os
from pathlib import Path
import sys
import unittest

try:
    import presidio_analyzer  # noqa: F401
    import pytest
except ImportError:  # the lightweight auth CI job installs neither
    raise unittest.SkipTest("requires pytest and presidio") from None

from werkzeug.security import generate_password_hash

USERNAME = "tester"
PASSWORD = "correct horse battery staple"
# app.py refuses to start without these, so set them before importing it.
os.environ.setdefault("PRESIDIO_SESSION_SECRET", "s" * 48)
os.environ["PRESIDIO_USERNAME"] = USERNAME
os.environ["PRESIDIO_PASSWORD_HASH"] = generate_password_hash(PASSWORD)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "presidio_service"))

import app as app_module  # noqa: E402
from app import app  # noqa: E402

SAMPLE = "Patient John Smith, SSN 126-48-6789, phone 555-123-4567, born 01/02/1980."


@pytest.fixture()
def client():
    app.config["TESTING"] = True
    # Failed logins in one test must not lock out the next.
    app_module.ip_throttle.reset()
    app_module.username_throttle.reset()
    with app.test_client() as client:
        yield client


@pytest.fixture()
def logged_in(client):
    res = client.post("/login", json={"username": USERNAME, "password": PASSWORD})
    assert res.status_code == 200
    return client


def test_health(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.get_json() == {"status": "ok"}


def test_index_serves_ui(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"Text Anonymizer" in res.data


def test_login_rejects_bad_credentials(client):
    res = client.post("/login", json={"username": USERNAME, "password": "wrong"})
    assert res.status_code == 401
    res = client.post("/login", json={"username": "ghost", "password": PASSWORD})
    assert res.status_code == 401


def test_login_logout_roundtrip(client):
    assert client.get("/session").get_json()["authenticated"] is False
    client.post("/login", json={"username": USERNAME, "password": PASSWORD})
    state = client.get("/session").get_json()
    assert state == {"authenticated": True, "username": USERNAME}
    client.post("/logout")
    assert client.get("/session").get_json()["authenticated"] is False


@pytest.mark.parametrize("path", ["/anonymize", "/pii/extract", "/pii/deidentify"])
def test_endpoints_require_login(client, path):
    res = client.post(path, json={"text": SAMPLE})
    assert res.status_code == 401


def test_anonymize_masks_pii(logged_in):
    res = logged_in.post("/anonymize", json={"text": SAMPLE})
    assert res.status_code == 200
    out = res.get_json()["text"]
    assert "John Smith" not in out
    assert "126-48-6789" not in out
    assert "<PII>" in out


def test_anonymize_validates_body(logged_in):
    assert logged_in.post("/anonymize", json={}).status_code == 400
    assert logged_in.post(
        "/anonymize", data="not json", content_type="application/json"
    ).status_code == 400
    assert logged_in.post("/anonymize", json={"text": 42}).status_code == 400
    res = logged_in.post(
        "/anonymize", json={"text": SAMPLE, "adjust_numbers": True, "number_delta": "abc"}
    )
    assert res.status_code == 400


def test_anonymize_number_adjustment(logged_in):
    res = logged_in.post(
        "/anonymize",
        json={"text": "Dosage 10 mg", "adjust_numbers": True, "number_delta": 5},
    )
    assert res.status_code == 200
    assert "15" in res.get_json()["text"]


def test_pii_extract_returns_entities(logged_in):
    res = logged_in.post("/pii/extract", json={"text": SAMPLE})
    assert res.status_code == 200
    entities = res.get_json()["entities"]
    assert entities
    labels = {e["label"] for e in entities}
    assert "PERSON" in labels and "US_SSN" in labels
    for ent in entities:
        assert set(ent) == {"label", "text", "start", "end", "score"}


def test_pii_deidentify_mask(logged_in):
    res = logged_in.post("/pii/deidentify", json={"text": SAMPLE, "method": "mask"})
    assert res.status_code == 200
    body = res.get_json()
    assert body["method"] == "mask"
    assert "John Smith" not in body["text"]
    assert "[PERSON]" in body["text"]


def test_pii_deidentify_rejects_bad_input(logged_in):
    res = logged_in.post("/pii/deidentify", json={"text": SAMPLE, "method": "nope"})
    assert res.status_code == 400
    res = logged_in.post(
        "/pii/deidentify",
        json={"text": SAMPLE, "method": "shift_dates", "date_shift_days": "many"},
    )
    assert res.status_code == 400


def test_pii_deidentify_shift_dates(logged_in):
    res = logged_in.post(
        "/pii/deidentify",
        json={"text": "Born 01/02/1980, John Smith.", "method": "shift_dates", "date_shift_days": 10},
    )
    assert res.status_code == 200
    assert "01/12/1980" in res.get_json()["text"]


@pytest.mark.parametrize("delta", [0.9, True, "1e999", 1e308 * 10])
def test_anonymize_rejects_non_integer_deltas(logged_in, delta):
    res = logged_in.post(
        "/anonymize", json={"text": "Dosage 10 mg", "adjust_numbers": True, "number_delta": delta}
    )
    assert res.status_code == 400


def test_integral_float_delta_is_accepted(logged_in):
    res = logged_in.post(
        "/anonymize", json={"text": "Dosage 10 mg", "adjust_numbers": True, "number_delta": 5.0}
    )
    assert res.status_code == 200 and "15" in res.get_json()["text"]


def test_login_with_non_ascii_password_does_not_crash(client):
    res = client.post("/login", json={"username": USERNAME, "password": "pässword"})
    assert res.status_code == 401


def test_non_json_content_type_is_refused(logged_in):
    res = logged_in.post("/anonymize", data='{"text": "x"}', content_type="text/plain")
    assert res.status_code == 415
    assert "error" in res.get_json()


def test_text_over_the_limit_is_refused(logged_in):
    too_long = "a" * (app_module.security_config.max_text_chars + 1)
    for path in ("/anonymize", "/pii/extract", "/pii/deidentify"):
        res = logged_in.post(path, json={"text": too_long})
        assert res.status_code == 413, path
        assert "error" in res.get_json()


@pytest.mark.parametrize("lang", ["xx", ["en"], 7])
def test_invalid_lang_is_a_json_400(logged_in, lang):
    for path in ("/pii/extract", "/pii/deidentify"):
        res = logged_in.post(path, json={"text": SAMPLE, "lang": lang})
        assert res.status_code == 400, path
        assert "lang" in res.get_json()["error"]


def test_out_of_range_date_shift_is_refused(logged_in):
    res = logged_in.post(
        "/pii/deidentify", json={"text": SAMPLE, "method": "shift_dates", "date_shift_days": 10**12}
    )
    assert res.status_code == 400


def test_responses_carry_security_headers(client):
    for path in ("/", "/health", "/session"):
        headers = client.get(path).headers
        assert headers["Cache-Control"] == "no-store", path
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]


def test_unknown_route_and_wrong_method_answer_in_json(client):
    assert client.get("/nope").get_json() == {"error": "Not Found"}
    res = client.get("/anonymize")
    assert res.status_code == 405 and "error" in res.get_json()


def test_unexpected_error_is_json_and_does_not_echo_the_request(logged_in, monkeypatch):
    def boom(text, **_kwargs):
        raise RuntimeError(f"failed on {text}")

    monkeypatch.setattr(app_module, "extract_pii", boom)
    res = logged_in.post("/pii/extract", json={"text": SAMPLE})
    assert res.status_code == 500
    assert res.get_json() == {"error": "Internal error."}
    assert "John Smith" not in res.get_data(as_text=True)


def test_login_is_paused_after_repeated_failures(client):
    for _ in range(5):
        assert client.post("/login", json={"username": USERNAME, "password": "wrong"}).status_code == 401
    res = client.post("/login", json={"username": USERNAME, "password": PASSWORD})
    assert res.status_code == 429
    assert int(res.headers["Retry-After"]) > 0
    assert client.get("/session").get_json()["authenticated"] is False


def test_successful_login_clears_the_failure_count(client):
    for _ in range(4):
        client.post("/login", json={"username": USERNAME, "password": "wrong"})
    assert client.post("/login", json={"username": USERNAME, "password": PASSWORD}).status_code == 200
    for _ in range(4):
        client.post("/login", json={"username": USERNAME, "password": "wrong"})
    assert client.post("/login", json={"username": USERNAME, "password": PASSWORD}).status_code == 200


@pytest.mark.parametrize("body", [{"username": USERNAME}, {"username": 7, "password": PASSWORD},
                                  {"username": USERNAME, "password": "x" * 5000}])
def test_malformed_login_is_a_401(client, body):
    assert client.post("/login", json=body).status_code == 401


def test_session_cookie_is_secure_only_over_https(client):
    creds = {"username": USERNAME, "password": PASSWORD}
    https = client.post("/login", json=creds, base_url="https://localhost").headers["Set-Cookie"]
    assert "Secure" in https and "HttpOnly" in https and "SameSite=Lax" in https
    plain = client.post("/login", json=creds, base_url="http://localhost").headers["Set-Cookie"]
    assert "Secure" not in plain and "HttpOnly" in plain


def test_forwarded_proto_from_the_proxy_marks_the_cookie_secure(client):
    res = client.post(
        "/login", json={"username": USERNAME, "password": PASSWORD}, headers={"X-Forwarded-Proto": "https"}
    )
    assert "Secure" in res.headers["Set-Cookie"]
    assert "Strict-Transport-Security" in res.headers


def test_remove_unusual_words_drops_long_and_symbol_laden_words(logged_in):
    res = logged_in.post(
        "/anonymize",
        json={"text": "John Smith took pneumonoultramicroscopic dose x^2#y today.", "remove_unusual_words": True},
    )
    out = res.get_json()["text"]
    assert res.status_code == 200
    assert "pneumonoultramicroscopic" not in out and "x^2#y" not in out
    assert "took" in out and "dose" in out
    # The redaction marker itself survives the filter.
    assert "<PII>" in out and "John Smith" not in out


def test_adjust_data_uses_the_adjusted_placeholder(logged_in):
    out = logged_in.post("/anonymize", json={"text": SAMPLE, "adjust_data": True}).get_json()["text"]
    assert "<PII_ADJUSTED>" in out and "John Smith" not in out
