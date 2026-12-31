"""Fail-closed security configuration for the Presidio web service."""

from collections.abc import Mapping
from dataclasses import dataclass
import os
import re

from werkzeug.security import check_password_hash


@dataclass(frozen=True)
class SecurityConfig:
    session_secret: str
    username: str
    password_hash: str
    # Optional deployment settings; see README "Optional settings".
    session_hours: int = 8
    trusted_proxies: int = 1
    max_text_chars: int = 100_000
    pattern_seconds: int = 10
    frame_ancestors: str = "'none'"


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} must be set before the service starts.")
    return value


def _optional_int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    # ASCII digits only: str.isdigit() also accepts "²" and "٣".
    if not re.fullmatch(r"[0-9]{1,9}", raw) or not low <= int(raw) <= high:
        raise RuntimeError(f"{name} must be a whole number from {low} to {high}.")
    return int(raw)


def _frame_ancestors(env: Mapping[str, str]) -> str:
    tokens = env.get("PRESIDIO_FRAME_ANCESTORS", "").split()
    if not tokens or tokens == ["'none'"]:
        return "'none'"
    # The value goes into a response header, so accept only CSP source tokens:
    # 'self', or an https origin whose host is localhost or a dotted name that
    # may start with one "*." label.
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    origin = rf"https://(?:localhost|(?:\*\.)?{label}(?:\.{label})+)(?::[0-9]{{1,5}})?"
    if not all(re.fullmatch(rf"'self'|{origin}", token) for token in tokens):
        raise RuntimeError(
            "PRESIDIO_FRAME_ANCESTORS must be 'none', or a space-separated list of 'self' and https:// origins."
        )
    # Joined with plain spaces: a newline or other separator between tokens
    # must not reach the header.
    return " ".join(tokens)


def _validate_password_hash(password_hash: str) -> None:
    error = (
        "PRESIDIO_PASSWORD_HASH must be a valid Werkzeug scrypt hash "
        "(n>=32768, r>=8, p>=1) or PBKDF2-SHA256/SHA512 hash "
        "(iterations>=600000)."
    )
    try:
        method, salt, digest = password_hash.split("$", 2)
        parts = method.split(":")
        if len(salt) < 16 or not salt.isalnum():
            raise ValueError

        if parts[0] == "scrypt" and len(parts) == 4:
            n, r, p = (int(value) for value in parts[1:])
            if n < 32768 or r < 8 or p < 1:
                raise ValueError
            expected_digest_length = 128
        elif parts[0] == "pbkdf2" and len(parts) == 3:
            algorithm, iterations = parts[1], int(parts[2])
            if algorithm not in {"sha256", "sha512"} or iterations < 600000:
                raise ValueError
            expected_digest_length = 64 if algorithm == "sha256" else 128
        else:
            raise ValueError

        if len(digest) != expected_digest_length or not re.fullmatch(
            r"[0-9a-f]+", digest
        ):
            raise ValueError

        # Exercise Werkzeug's parser once at startup so malformed hashes cannot
        # turn every login attempt into a server error.
        check_password_hash(password_hash, "__configuration_probe__")
    except (TypeError, ValueError):
        raise RuntimeError(error) from None


def load_security_config(env: Mapping[str, str] | None = None) -> SecurityConfig:
    """Load authentication settings without providing insecure defaults."""
    source = os.environ if env is None else env
    session_secret = _required(source, "PRESIDIO_SESSION_SECRET")
    username = _required(source, "PRESIDIO_USERNAME")
    password_hash = _required(source, "PRESIDIO_PASSWORD_HASH")

    if len(session_secret) < 32:
        raise RuntimeError("PRESIDIO_SESSION_SECRET must be at least 32 characters.")
    if len(username) > 128:
        raise RuntimeError("PRESIDIO_USERNAME must be at most 128 characters.")
    _validate_password_hash(password_hash)

    return SecurityConfig(
        session_secret=session_secret,
        username=username,
        password_hash=password_hash,
        session_hours=_optional_int(source, "PRESIDIO_SESSION_HOURS", 8, 1, 24 * 30),
        trusted_proxies=_optional_int(source, "PRESIDIO_TRUSTED_PROXIES", 1, 0, 5),
        max_text_chars=_optional_int(source, "PRESIDIO_MAX_TEXT_CHARS", 100_000, 1_000, 1_000_000),
        pattern_seconds=_optional_int(source, "PRESIDIO_PATTERN_SECONDS", 10, 1, 60),
        frame_ancestors=_frame_ancestors(source),
    )
