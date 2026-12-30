"""
Flask application for the Presidio anonymization microservice.
"""
from datetime import timedelta
import hmac
from pathlib import Path
import re
import sys

from flask import Flask, jsonify, render_template, request, session
from flask.sessions import SecureCookieSessionInterface
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

from security_config import load_security_config
from throttle import LoginThrottle

try:
    from anonymize_data.core import get_analyzer
    from anonymize_data.openmed_tools import DEIDENTIFY_METHODS, deidentify, extract_pii, replace_spans
except ModuleNotFoundError:
    # Running from presidio_service/ without the package installed: the
    # repository root (one level up) holds anonymize_data/.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from anonymize_data.core import get_analyzer
    from anonymize_data.openmed_tools import DEIDENTIFY_METHODS, deidentify, extract_pii, replace_spans

LANGUAGES = ("en",)
MAX_DATE_SHIFT_DAYS = 36_500
MAX_NUMBER_DELTA = 10**9
MAX_PASSWORD_CHARS = 1024
PLACEHOLDER = "<PII>"
PLACEHOLDER_ADJUSTED = "<PII_ADJUSTED>"

app = Flask(__name__)
security_config = load_security_config()
app.secret_key = security_config.session_secret
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=security_config.session_hours),
    # JSON escapes can take six bytes per character.
    MAX_CONTENT_LENGTH=security_config.max_text_chars * 6 + 16_384,
)
if security_config.trusted_proxies:
    # Behind a TLS-terminating proxy (Replit, most hosts) the client address
    # and scheme arrive in X-Forwarded-* headers.
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=security_config.trusted_proxies, x_proto=security_config.trusted_proxies
    )


class _SessionInterface(SecureCookieSessionInterface):
    """Mark the session cookie Secure whenever the request arrived over HTTPS.

    A fixed setting would either leave the cookie exposed on an HTTPS
    deployment or break login on plain-HTTP localhost.
    """

    def get_cookie_secure(self, app: Flask) -> bool:
        return request.is_secure


app.session_interface = _SessionInterface()

# Five wrong passwords from one address, or twenty for one username from
# anywhere, pause logins for that key for five minutes.
ip_throttle = LoginThrottle(max_failures=5, window_seconds=300)
username_throttle = LoginThrottle(max_failures=20, window_seconds=300)

# The page still carries inline script and style, hence 'unsafe-inline'.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    f"img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors {security_config.frame_ancestors}"
)

# Warm the shared engine at import time so the first request doesn't pay the
# spaCy model load.
get_analyzer()


class ApiError(Exception):
    """A request the API refuses, answered as ``{"error": message}``."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@app.errorhandler(ApiError)
def _api_error(err: ApiError):
    return jsonify({"error": err.message}), err.status


@app.errorhandler(HTTPException)
def _http_error(err: HTTPException):
    return jsonify({"error": err.name}), err.code


@app.errorhandler(Exception)
def _unexpected_error(err: Exception):
    # Log the type only: an exception message can quote the request text.
    app.logger.error("Unhandled %s on %s", type(err).__name__, request.path)
    return jsonify({"error": "Internal error."}), 500


@app.after_request
def _security_headers(response):
    # Responses carry PHI or its redacted form; nothing may cache them.
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    if security_config.frame_ancestors == "'none'":
        response.headers["X-Frame-Options"] = "DENY"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def _is_logged_in() -> bool:
    return bool(session.get("authenticated"))


def _require_login() -> None:
    if not _is_logged_in():
        raise ApiError(401, "Login required.")


def _json_body() -> dict:
    """Return the request's JSON object.

    Insisting on the JSON content type means a cross-site form post, which
    cannot set it, is refused even if a browser were to send the cookie.
    """
    if not request.is_json:
        raise ApiError(415, "Send JSON with Content-Type: application/json.")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "Request body must be a JSON object.")
    return data


def _parse_int(value, default: int = 0) -> int | None:
    """Coerce a JSON value to int, returning None when it isn't a whole number.

    bool is rejected even though it subclasses int, and floats only pass when
    integral: int(0.9) would silently apply 0 instead of what was sent.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _text_field(data: dict) -> str:
    if "text" not in data:
        raise ApiError(400, "Missing 'text' field in JSON body.")
    text = data["text"]
    if not isinstance(text, str):
        raise ApiError(400, "'text' must be a string.")
    if len(text) > security_config.max_text_chars:
        raise ApiError(413, f"'text' is longer than {security_config.max_text_chars} characters.")
    return text


def _int_field(data: dict, field: str, limit: int) -> int:
    value = _parse_int(data.get(field))
    if value is None or abs(value) > limit:
        raise ApiError(400, f"'{field}' must be an integer between -{limit} and {limit}.")
    return value


def _choice_field(data: dict, field: str, allowed: tuple[str, ...], default: str) -> str:
    value = data.get(field, default)
    if not isinstance(value, str) or value not in allowed:
        raise ApiError(400, f"Invalid {field}. Choose one of: {', '.join(allowed)}")
    return value


def _adjust_numbers(text: str, delta: int) -> str:
    if delta == 0:
        return text

    def replace_number(match: re.Match) -> str:
        return str(int(match.group(0)) + delta)

    return re.sub(r"\d+", replace_number, text)


def _remove_unusual_words(text: str) -> str:
    """Drop very long words and words containing unusual symbols."""
    words = text.split()
    filtered = []
    for word in words:
        # The placeholder's own angle brackets must not count as unusual, or
        # every redaction marker would vanish from the output.
        candidate = word.replace(PLACEHOLDER_ADJUSTED, "").replace(PLACEHOLDER, "")
        normalized = re.sub(r"[^A-Za-z]", "", candidate)
        if normalized and len(normalized) > 14:
            continue
        if re.search(r"[^\w\s.,!?;:'\"()\-]", candidate):
            continue
        filtered.append(word)
    return " ".join(filtered)


@app.get("/")
def index():
    """Serve the web UI for text anonymization."""
    return render_template("index.html", logged_in=_is_logged_in())


@app.get("/health")
def health():
    """Health check endpoint."""
    return jsonify({"status": "ok"}), 200


def _too_many_attempts(wait_seconds: int):
    response = jsonify({"error": "Too many failed attempts. Try again later."})
    response.headers["Retry-After"] = str(wait_seconds)
    return response, 429


@app.post("/login")
def login():
    data = _json_body()
    username = data.get("username")
    password = data.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or len(password) > MAX_PASSWORD_CHARS:
        raise ApiError(401, "Invalid username or password.")

    ip_key = request.remote_addr or "unknown"
    username_key = username.lower()[:128]
    wait = max(ip_throttle.retry_after(ip_key), username_throttle.retry_after(username_key))
    if wait:
        return _too_many_attempts(wait)

    # The hash runs even for an unknown username, so the response time does
    # not reveal which usernames exist.
    username_ok = hmac.compare_digest(username.encode("utf-8"), security_config.username.encode("utf-8"))
    password_ok = check_password_hash(security_config.password_hash, password)
    if not (username_ok and password_ok):
        ip_throttle.record_failure(ip_key)
        username_throttle.record_failure(username_key)
        raise ApiError(401, "Invalid username or password.")

    ip_throttle.reset(ip_key)
    username_throttle.reset(username_key)
    # Start from an empty session so a cookie planted before login is not kept.
    session.clear()
    session.permanent = True
    session["authenticated"] = True
    session["username"] = username
    return jsonify({"status": "ok", "username": username}), 200


@app.post("/logout")
def logout():
    session.clear()
    return jsonify({"status": "ok"}), 200


@app.get("/session")
def session_state():
    return jsonify({"authenticated": _is_logged_in(), "username": session.get("username")}), 200


@app.post("/anonymize")
def anonymize():
    """
    Anonymize PII in the provided text.
    Request JSON: {"text": "...", "adjust_data": bool, "adjust_numbers": bool, "number_delta": int,
                   "remove_unusual_words": bool}
    Response JSON: {"text": "..."}
    """
    _require_login()
    data = _json_body()
    text = _text_field(data)
    delta = _int_field(data, "number_delta", MAX_NUMBER_DELTA)

    placeholder = PLACEHOLDER_ADJUSTED if data.get("adjust_data") else PLACEHOLDER
    anonymized = replace_spans(text, extract_pii(text), lambda _entity: placeholder)

    if data.get("adjust_numbers"):
        anonymized = _adjust_numbers(anonymized, delta)

    if data.get("remove_unusual_words"):
        anonymized = _remove_unusual_words(anonymized)

    return jsonify({"text": anonymized}), 200


@app.post("/pii/extract")
def pii_extract():
    """PII extraction.

    Request JSON:  {"text": "...", "lang": "en"}
    Response JSON: {"entities": [{"label", "text", "start", "end", "score"}, ...]}
    """
    _require_login()
    data = _json_body()
    entities = extract_pii(_text_field(data), lang=_choice_field(data, "lang", LANGUAGES, "en"))
    return jsonify({"entities": [e.to_dict() for e in entities]}), 200


@app.post("/pii/deidentify")
def pii_deidentify():
    """De-identification.

    Request JSON:  {"text": "...", "method": "mask|replace|hash|shift_dates",
                    "lang": "en", "date_shift_days": int}
    Response JSON: {"text": "...", "method": "..."}
    """
    _require_login()
    data = _json_body()
    method = _choice_field(data, "method", DEIDENTIFY_METHODS, "mask")
    result = deidentify(
        _text_field(data),
        method=method,
        lang=_choice_field(data, "lang", LANGUAGES, "en"),
        date_shift_days=_int_field(data, "date_shift_days", MAX_DATE_SHIFT_DAYS),
    )
    return jsonify({"text": result, "method": method}), 200


if __name__ == "__main__":
    # Local development only; use Gunicorn in production. Replit's preview
    # reaches the dev server from outside the container, hence all interfaces.
    app.run(host="0.0.0.0", port=5000)  # noqa: S104
