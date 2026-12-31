"""API tests for the Flask microservice.

Run with: ``pytest tests/test_app.py``
(requires presidio + the ``en_core_web_lg`` spaCy model).
"""

from collections import Counter
import os
from pathlib import Path
import sys
import threading
import time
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


@pytest.mark.parametrize("path", ["/anonymize", "/pii/extract", "/pii/deidentify"])
def test_text_with_half_a_surrogate_pair_is_a_400(logged_in, path):
    res = logged_in.post(path, json={"text": "Jane Roe \ud800 MRN 4471920"})
    assert res.status_code == 400
    assert "Unicode" in res.get_json()["error"]


def test_thousands_of_nested_brackets_are_a_400(client):
    res = client.post("/login", data="[" * 200_000, content_type="application/json")
    assert res.status_code == 400
    assert res.get_json() == {"error": "Request body must be a JSON object."}


def test_a_number_too_long_to_adjust_is_refused(logged_in):
    body = {"text": "Count " + "7" * 5000, "adjust_numbers": True, "number_delta": 1}
    res = logged_in.post("/anonymize", json=body)
    assert res.status_code == 400
    assert "adjust_numbers" in res.get_json()["error"]


def test_a_body_of_twelve_byte_escapes_under_the_text_limit_is_not_too_large(client):
    # json= writes each of these characters as twelve bytes. The body goes to
    # /login so that only its size is tested, not how long detection takes.
    padding = "\U0001f600" * (app_module.security_config.max_text_chars * 6 // 10)
    res = client.post("/login", json={"username": USERNAME, "password": "wrong", "padding": padding})
    assert res.status_code == 401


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


def test_a_scan_cut_short_by_a_timeout_returns_no_text(logged_in, caplog):
    from presidio_analyzer import pattern_recognizer

    from anonymize_data import set_pattern_timeout

    slow = "Jane Roe, MRN 4471920. " + "a." * 9_900 + "@"
    before = pattern_recognizer.REGEX_TIMEOUT_SECONDS
    set_pattern_timeout(0.05)
    try:
        for path in ("/anonymize", "/pii/extract", "/pii/deidentify"):
            caplog.clear()
            res = logged_in.post(path, json={"text": slow})
            assert res.status_code == 422, path
            assert set(res.get_json()) == {"error"}, path
            assert "smaller parts" in res.get_json()["error"], path
            refusal = [record.getMessage() for record in caplog.records if record.name == app.logger.name]
            assert len(refusal) == 1 and "ran out of time on pattern" in refusal[0], path
            for told in (res.get_data(as_text=True), refusal[0]):
                for part in ("Jane", "Roe", "4471920", "a.a"):
                    assert part not in told, (path, part)
    finally:
        set_pattern_timeout(before)


def test_text_that_cannot_be_split_into_words_in_time_returns_no_text(logged_in, caplog, monkeypatch):
    from anonymize_data import core

    # 20,000 commas with no space keep the tokenizer busy for many times the service's limit.
    text = "Jane Roe, MRN 4471920. " + "," * 20_000
    monkeypatch.setattr(core, "TOKENIZER_SECONDS", 0.2)
    for path in ("/anonymize", "/pii/extract", "/pii/deidentify"):
        caplog.clear()
        started = time.perf_counter()
        res = logged_in.post(path, json={"text": text})
        assert time.perf_counter() - started < 5, path
        assert res.status_code == 422, path
        assert set(res.get_json()) == {"error"}, path
        assert "no space or line break" in res.get_json()["error"], path
        refusal = [record.getMessage() for record in caplog.records if record.name == app.logger.name]
        assert len(refusal) == 1 and "Splitting the text into words ran out of time" in refusal[0], path
        for told in (res.get_data(as_text=True), refusal[0]):
            for part in ("Jane", "Roe", "4471920", ",,"):
                assert part not in told, (path, part)


def test_an_ordinary_note_at_the_size_limit_succeeds_under_the_cap(logged_in):
    limit = app_module.security_config.max_text_chars
    note = ((SAMPLE + "\n") * (limit // len(SAMPLE) + 1))[:limit]
    res = logged_in.post("/pii/deidentify", json={"text": note})
    assert res.status_code == 200
    assert "126-48-6789" not in res.get_json()["text"]


def test_the_service_caps_the_time_one_pattern_may_run():
    from presidio_analyzer import pattern_recognizer

    assert pattern_recognizer.REGEX_TIMEOUT_SECONDS == app_module.security_config.pattern_seconds == 10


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
    assert "POST" in res.headers["Allow"]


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


def _login_from(client, address, password):
    # The app trusts one proxy by default, so the address it sees is this header.
    return client.post(
        "/login", json={"username": USERNAME, "password": password}, headers={"X-Forwarded-For": address}
    )


def test_wrong_passwords_sent_at_the_same_moment_cannot_exceed_the_limit():
    app_module.ip_throttle.reset()
    app_module.username_throttle.reset()
    start = threading.Barrier(20)
    statuses = []

    def guess():
        with app.test_client() as one_client:
            start.wait()
            statuses.append(one_client.post("/login", json={"username": USERNAME, "password": "wrong"}).status_code)

    threads = [threading.Thread(target=guess) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert Counter(statuses) == {401: 5, 429: 15}


def test_twenty_failures_for_one_username_pause_it_from_every_address(client):
    for n in range(20):
        assert _login_from(client, f"203.0.113.{n // 4}", "wrong").status_code == 401
    res = _login_from(client, "198.51.100.9", PASSWORD)
    assert res.status_code == 429
    # Nothing was checked, so the refusal does not count against that address.
    assert app_module.ip_throttle.begin("198.51.100.9") == 0


def test_a_successful_login_leaves_other_addresses_failures_counted(client):
    for n in range(16):
        _login_from(client, f"203.0.113.{n // 4}", "wrong")
    assert _login_from(client, "198.51.100.9", PASSWORD).status_code == 200
    for n in range(4):
        assert _login_from(client, f"203.0.113.{10 + n}", "wrong").status_code == 401
    assert _login_from(client, "198.51.100.9", PASSWORD).status_code == 429


@pytest.mark.parametrize("field", ["username", "password"])
def test_half_a_surrogate_pair_in_a_login_is_a_401_that_adds_nothing_to_the_limiter(client, field):
    # Nothing is hashed for it, so it must not be a free way to fill the table.
    for n in range(8):
        body = {"username": f"user-{n}", "password": PASSWORD, field: f"{n}\ud800"}
        assert client.post("/login", json=body).status_code == 401
    assert len(app_module.username_throttle._failures) == 0
    assert len(app_module.ip_throttle._failures) == 0


def test_made_up_usernames_cannot_push_a_paused_username_out(client, monkeypatch):
    small = app_module.LoginThrottle(max_failures=20, window_seconds=300, max_keys=30)
    monkeypatch.setattr(app_module, "username_throttle", small)
    for n in range(20):
        assert _login_from(client, f"203.0.113.{n // 4}", "wrong").status_code == 401
    for n in range(60):
        res = client.post(
            "/login",
            json={"username": f"made-up-{n}", "password": "x"},
            headers={"X-Forwarded-For": f"198.51.100.{n}"},
        )
        assert res.status_code == (401 if n < 29 else 429), n
    assert _login_from(client, "192.0.2.7", PASSWORD).status_code == 429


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


def test_a_session_ends_a_fixed_time_after_sign_in_however_fresh_its_cookie(client):
    with client.session_transaction() as stored:
        stored["authenticated"] = True
        stored["username"] = USERNAME
        stored["signed_in_at"] = int(time.time()) - app_module.SESSION_SECONDS - 1
    assert client.get("/session").get_json() == {"authenticated": False, "username": None}
    assert client.post("/anonymize", json={"text": SAMPLE}).status_code == 401


def test_a_session_with_no_sign_in_time_is_not_signed_in(client):
    with client.session_transaction() as stored:
        stored["authenticated"] = True
        stored["username"] = USERNAME
    assert client.get("/session").get_json()["authenticated"] is False


def test_using_a_session_does_not_push_its_expiry_back(logged_in):
    for res in (logged_in.get("/session"), logged_in.post("/pii/extract", json={"text": SAMPLE})):
        assert res.status_code == 200
        assert "Set-Cookie" not in res.headers


def test_a_session_one_minute_short_of_its_lifetime_still_works(client):
    with client.session_transaction() as stored:
        stored["authenticated"] = True
        stored["username"] = USERNAME
        stored["signed_in_at"] = int(time.time()) - app_module.SESSION_SECONDS + 60
    assert client.get("/session").get_json() == {"authenticated": True, "username": USERNAME}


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
