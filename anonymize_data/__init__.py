"""
anonymize_data: de-identification of medical text.

- ``anonymize_medical_text`` (``core``): one-shot pipeline with fixed
  replacements, date shifting and rare-disease suppression.
- ``extract_pii`` / ``deidentify`` / ``BatchProcessor`` (``openmed_tools``):
  structured detection and four de-identification methods.
"""

from .core import (
    DetectionIncomplete,
    UnbrokenTextTooLong,
    anonymize_medical_text,
    build_analyzer,
    confirm_timeouts_are_seen,
    set_pattern_timeout,
)
from .openmed_tools import (
    DEIDENTIFY_METHODS,
    BatchProcessor,
    PiiEntity,
    deidentify,
    extract_pii,
    replace_spans,
)

__all__ = [
    "anonymize_medical_text",
    "build_analyzer",
    "set_pattern_timeout",
    "confirm_timeouts_are_seen",
    "DetectionIncomplete",
    "UnbrokenTextTooLong",
    "extract_pii",
    "deidentify",
    "replace_spans",
    "BatchProcessor",
    "PiiEntity",
    "DEIDENTIFY_METHODS",
]

__version__ = "0.3.0"
