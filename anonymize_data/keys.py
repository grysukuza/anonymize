"""The secret key behind every pseudonym: hash tokens, synthetic replacements
and date shifts."""

from __future__ import annotations

import os
import secrets

# A public salt would let anyone hash candidate SSNs or birth dates and match
# released tokens, so the key comes from the deployment. Without one, a random
# per-process key keeps output unguessable, but it only stays stable for the
# life of the process. A blank value counts as unset: a key of spaces is as
# guessable as a public salt.
_PROCESS_KEY = ((os.environ.get("ANONYMIZE_HASH_KEY") or "").strip() or secrets.token_hex(32)).encode("utf-8")


def pseudonym_key(explicit: bytes | str | None = None) -> bytes:
    """Return ``explicit`` as bytes, or the deployment key when it is blank."""
    if isinstance(explicit, str):
        explicit = explicit.encode("utf-8")
    return explicit if explicit and explicit.strip() else _PROCESS_KEY
