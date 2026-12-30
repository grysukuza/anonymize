"""Core functionality for HIPAA-oriented medical text anonymization."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import re
import threading

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.context_aware_enhancers import LemmaContextAwareEnhancer
from presidio_anonymizer import AnonymizerEngine, OperatorConfig

from .keys import pseudonym_key
from .recognizers import build_safe_harbor_recognizers

# Heuristic pattern list for very rare/traceable conditions; remove from output.
RARE_DISEASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bprogeria\b", re.IGNORECASE),
    re.compile(r"\bfatal familial insomnia\b", re.IGNORECASE),
    re.compile(r"\bkuru\b", re.IGNORECASE),
    re.compile(r"\bparaneoplastic pemphigus\b", re.IGNORECASE),
    re.compile(r"\bgerstmann[- ]str[aä]ussler[- ]scheinker\b", re.IGNORECASE),
    re.compile(r"\bcreutzfeldt[- ]jakob\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class _DateShiftConfig:
    seed: str
    min_days: int = -30
    max_days: int = 30


def _remove_rare_disease_terms(text: str) -> str:
    cleaned = text
    for pattern in RARE_DISEASE_PATTERNS:
        cleaned = pattern.sub("[CONDITION_REDACTED]", cleaned)
    return cleaned


def _shift_dates(text: str, config: _DateShiftConfig) -> str:
    """Apply deterministic date shifting to reduce linkage risk while keeping chronology."""

    # Keyed, so the offset can't be recomputed from the public seed, and never
    # zero, which would leave every date as it was.
    offsets = [d for d in range(config.min_days, config.max_days + 1) if d != 0]
    digest = hmac.new(pseudonym_key(), config.seed.encode("utf-8"), hashlib.sha256).hexdigest()
    shift_days = offsets[int(digest, 16) % len(offsets)]

    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        for fmt in ("%m/%d/%Y", "%m/%d/%y", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(raw, fmt)
                shifted = parsed + timedelta(days=shift_days)
                return shifted.strftime(fmt)
            except (ValueError, OverflowError):  # not this format, or too near year 9999 to shift
                continue
        return raw

    return re.sub(r"\b(?:\d{1,2}/\d{1,2}/\d{2,4}|\d{4}-\d{2}-\d{2})\b", _replace, text)


def _build_operators() -> dict[str, OperatorConfig]:
    return {
        "DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"}),
        # The whole number: masking the last four digits left the area code and exchange.
        "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "[PHONE_REDACTED]"}),
        "EMAIL_ADDRESS": OperatorConfig("redact", {}),
        "PERSON": OperatorConfig("replace", {"new_value": "Patient"}),
        "DATE_TIME": OperatorConfig("replace", {"new_value": "[DATE_SHIFTED]"}),
        "LOCATION": OperatorConfig("replace", {"new_value": "[REGION_REDACTED]"}),
        # Entity names must match what Presidio's recognizers actually emit.
        "US_SSN": OperatorConfig("replace", {"new_value": "XXX-XX-XXXX"}),
        "MEDICAL_RECORD_NUMBER": OperatorConfig("replace", {"new_value": "MRNXXXXXX"}),
        "HOSPITAL": OperatorConfig("replace", {"new_value": "[FACILITY_REDACTED]"}),
        "CREDIT_CARD": OperatorConfig("replace", {"new_value": "XXXX-XXXX-XXXX-XXXX"}),
        "US_BANK_NUMBER": OperatorConfig("replace", {"new_value": "XXXX-XXXX-XXXX-XXXX"}),
        "IBAN_CODE": OperatorConfig("replace", {"new_value": "[IBAN_REDACTED]"}),
        "US_DRIVER_LICENSE": OperatorConfig("replace", {"new_value": "[LICENSE_REDACTED]"}),
        "URL": OperatorConfig("replace", {"new_value": "[URL_REDACTED]"}),
        "IP_ADDRESS": OperatorConfig("replace", {"new_value": "[IP_REDACTED]"}),
        "US_PASSPORT": OperatorConfig("replace", {"new_value": "[PASSPORT_REDACTED]"}),
    }


def _register_custom_recognizers(analyzer: AnalyzerEngine) -> None:
    for recognizer in build_safe_harbor_recognizers():
        analyzer.registry.add_recognizer(recognizer)


class _BisectingContextEnhancer(LemmaContextAwareEnhancer):
    """Presidio's context enhancer with a binary search for the matched token.

    The stock lookup walks every token of the document for every detection, so
    a 77,000-character note with 2,500 detections spent half its time there.
    """

    def __init__(self) -> None:
        super().__init__()
        self._local = threading.local()

    def enhance_using_context(self, *args, **kwargs):
        try:
            return super().enhance_using_context(*args, **kwargs)
        finally:
            # Don't keep the last document alive between requests.
            self._local.__dict__.clear()

    def _find_index_of_match_token(self, word, start, tokens, tokens_indices) -> int:
        local = self._local
        if getattr(local, "tokens", None) is not tokens:
            local.tokens = tokens
            local.token_ends = [index + len(token) for index, token in zip(tokens_indices, tokens, strict=True)]
        # The first token that ends after ``start`` is the one covering it.
        position = bisect_right(local.token_ends, start)
        if position == len(local.token_ends):
            raise ValueError(f"Did not find word '{word}' in the list of tokens although it is expected to be found")
        return position


def build_analyzer() -> AnalyzerEngine:
    """Build an AnalyzerEngine with the project's recognizers registered."""
    # spaCy's parser stays on. Presidio never reads the parse, but the entity
    # recognizer respects the sentence boundaries it sets: without it, 41 of
    # 7,743 test notes got different detections and one lost a name.
    analyzer = AnalyzerEngine(context_aware_enhancer=_BisectingContextEnhancer())
    _register_custom_recognizers(analyzer)
    return analyzer


# Engines are expensive to build (the analyzer loads a full spaCy model), so the
# whole package shares one lazily created pair.
_ANALYZER: AnalyzerEngine | None = None
_ANONYMIZER: AnonymizerEngine | None = None


def get_analyzer() -> AnalyzerEngine:
    """Return the shared AnalyzerEngine, building it on first use."""
    global _ANALYZER
    if _ANALYZER is None:
        _ANALYZER = build_analyzer()
    return _ANALYZER


def get_anonymizer() -> AnonymizerEngine:
    """Return the shared AnonymizerEngine, building it on first use."""
    global _ANONYMIZER
    if _ANONYMIZER is None:
        _ANONYMIZER = AnonymizerEngine()
    return _ANONYMIZER


def anonymize_medical_text(text: str, *, patient_scope_seed: str = "default") -> str:
    """
    Apply layered anonymization strategies aligned with HIPAA safe-harbor goals.

    Techniques used:
    1. Presidio NER + pattern recognizers for direct identifiers.
    2. Deterministic date shifting (small data distortion preserving sequence utility).
    3. Rare disease redaction for quasi-identifier suppression.
    """
    analyzer = get_analyzer()
    anonymizer = get_anonymizer()

    preprocessed_text = _remove_rare_disease_terms(text)
    preprocessed_text = _shift_dates(preprocessed_text, _DateShiftConfig(seed=patient_scope_seed))

    analyzer_results = analyzer.analyze(text=preprocessed_text, language="en")
    result = anonymizer.anonymize(
        text=preprocessed_text,
        analyzer_results=analyzer_results,
        operators=_build_operators(),
    )
    return result.text
