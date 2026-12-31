"""
Flask application for the Presidio anonymization microservice.
"""
from datetime import timedelta
import hmac
from pathlib import Path
import re
import sys
import time
import traceback

from flask import Flask, jsonify, render_template, request, session
from flask.sessions import SecureCookieSessionInterface
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

from security_config import load_security_config
from throttle import LoginThrottle

try:
    from anonymize_data.core import (
        DetectionIncomplete,
        UnbrokenTextTooLong,
        confirm_timeouts_are_seen,
        get_analyzer,
        set_pattern_timeout,
    )
    from anonymize_data.openmed_tools import DEIDENTIFY_METHODS, deidentify, extract_pii, replace_spans
except ModuleNotFoundError:
    # Running from presidio_service/ without the package installed: the
    # repository root (one level up) holds anonymize_data/.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from anonymize_data.core import (
        DetectionIncomplete,
        UnbrokenTextTooLong,
        confirm_timeouts_are_seen,
        get_analyzer,
        set_pattern_timeout,
    )
    from anonymize_data.openmed_tools import DEIDENTIFY_METHODS, deidentify, extract_pii, replace_spans

LANGUAGES = ("en",)
MAX_DATE_SHIFT_DAYS = 36_500
MAX_NUMBER_DELTA = 10**9
# Python refuses to convert longer digit runs to a number and back.
MAX_NUMBER_DIGITS = 4000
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
    # Re-sending the cookie on every response would push its expiry back each
    # time, so a session in use would never end.
    SESSION_REFRESH_EACH_REQUEST=False,
    # A JSON escape can take twelve bytes for one character (a surrogate pair).
    MAX_CONTENT_LENGTH=security_config.max_text_chars * 12 + 16_384,
)
SESSION_SECONDS = security_config.session_hours * 3600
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
# anywhere, pause logins for that key for five minutes. The second limit is
# what holds when an attacker has many addresses; its cost is that anyone can
# keep the account's login paused by failing on purpose (README, "Login limits").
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
set_pattern_timeout(security_config.pattern_seconds)
# Refuse to start if a pattern timeout would go unnoticed (a changed Presidio
# or logging setup), instead of finding out from a note that came back partly
# scanned.
confirm_timeouts_are_seen()


class ApiError(Exception):
    """A request the API refuses, answered as ``{"error": message}``."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@app.errorhandler(ApiError)
def _api_error(err: ApiError):
    return jsonify({"error": err.message}), err.status


@app.errorhandler(DetectionIncomplete)
def _detection_incomplete(err: DetectionIncomplete):
    # A partial scan would send back text with identifiers still in it.
    # The reason names a pattern or a length, never the text.
    app.logger.warning("Scan refused: %s", err)
    if isinstance(err, UnbrokenTextTooLong):
        message = (
            "The text has long stretches with no space or line break, such as embedded data or a run of symbols. "
            "They cannot be checked in reasonable time, so nothing was returned. Remove them or break them up."
        )
    else:
        message = "The text could not be fully scanned in time, so nothing was returned. Send it in smaller parts."
    return jsonify({"error": message}), 422


@app.errorhandler(HTTPException)
def _http_error(err: HTTPException):
    response = jsonify({"error": err.name})
    response.status_code = err.code
    # Keep the headers the status relies on, such as Allow on a 405.
    for name, value in err.get_headers():
        if name.lower() not in ("content-type", "content-length"):
            response.headers[name] = value
    return response


@app.errorhandler(Exception)
def _unexpected_error(err: Exception):
    # Log the type and where it was raised, never the message: an exception
    # message can quote the request text.
    where = "".join(traceback.format_tb(err.__traceback__))
    app.logger.error("Unhandled %s on %s\n%s", type(err).__name__, request.path, where)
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
    """True for a session that was signed in less than the session lifetime ago.

    The lifetime runs from login, not from the last request.
    """
    signed_in_at = session.get("signed_in_at")
    if not session.get("authenticated") or not isinstance(signed_in_at, int):
        return False
    return time.time() - signed_in_at < SESSION_SECONDS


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
    try:
        data = request.get_json(silent=True)
    except RecursionError:
        # Thousands of nested brackets.
        data = None
    if not isinstance(data, dict):
        raise ApiError(400, "Request body must be a JSON object.")
    return data


def _is_utf8(value: str) -> bool:
    """False for a string holding half of a surrogate pair, which JSON can carry."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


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
    if not _is_utf8(text):
        raise ApiError(400, "'text' holds characters that are not valid Unicode.")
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
        digits = match.group(0)
        if len(digits) > MAX_NUMBER_DIGITS:
            # Refuse instead of leaving one number unadjusted without saying so.
            raise ApiError(400, f"'adjust_numbers' cannot change a number longer than {MAX_NUMBER_DIGITS} digits.")
        return str(int(digits) + delta)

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

    # No stored credential can hold half a surrogate pair, so there is nothing
    # to check. Refused before anything is counted: counting it would let a
    # request that costs no hash add a username to the limiter's table.
    if not (_is_utf8(username) and _is_utf8(password)):
        raise ApiError(401, "Invalid username or password.")

    # Each attempt is counted before its password is checked, so guesses sent
    # at the same moment cannot all slip under the limit. Only a correct
    # password takes its count back; an attempt that fails for any reason,
    # an exception included, stays counted.
    ip_key = request.remote_addr or "unknown"
    username_key = username.lower()[:128]
    wait = ip_throttle.begin(ip_key)
    if wait:
        return _too_many_attempts(wait)
    wait = username_throttle.begin(username_key)
    if wait:
        # Nothing was checked, so this is not a wrong guess from this address.
        ip_throttle.undo(ip_key)
        return _too_many_attempts(wait)

    # The hash runs for every username, known or not, so the response time
    # does not reveal which usernames exist.
    username_ok = hmac.compare_digest(username.encode("utf-8"), security_config.username.encode("utf-8"))
    password_ok = check_password_hash(security_config.password_hash, password)
    if not (username_ok and password_ok):
        raise ApiError(401, "Invalid username or password.")

    # This address knew the password, so its earlier slips are forgotten. The
    # username's count only loses this attempt: other addresses' wrong guesses
    # still stand.
    ip_throttle.reset(ip_key)
    username_throttle.undo(username_key)
    # Start from an empty session so a cookie planted before login is not kept.
    session.clear()
    session.permanent = True
    session["authenticated"] = True
    session["username"] = username
    session["signed_in_at"] = int(time.time())
    return jsonify({"status": "ok", "username": username}), 200


@app.post("/logout")
def logout():
    session.clear()
    return jsonify({"status": "ok"}), 200


@app.get("/session")
def session_state():
    logged_in = _is_logged_in()
    return jsonify({"authenticated": logged_in, "username": session.get("username") if logged_in else None}), 200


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
