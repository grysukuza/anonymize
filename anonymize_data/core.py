"""Core functionality for HIPAA-oriented medical text anonymization."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import logging
import random
import re
import sys
import threading

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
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


_NUMERIC_DATE = re.compile(r"\b(?:\d{1,2}/\d{1,2}/\d{2,4}|\d{4}-\d{2}-\d{2})\b")


def _moved(raw: str, days: int) -> str:
    """One numeric date moved by ``days``; returned as it was when it is not a real date."""
    for fmt in ("%m/%d/%Y", "%m/%d/%y", "%Y-%m-%d"):
        try:
            return (datetime.strptime(raw, fmt) + timedelta(days=days)).strftime(fmt)
        except (ValueError, OverflowError):  # not this format, or too near year 9999 to shift
            continue
    return raw


def _shift_days(config: _DateShiftConfig) -> int:
    # Keyed, so the offset can't be recomputed from the public seed, and never
    # zero, which would leave every date as it was.
    offsets = [d for d in range(config.min_days, config.max_days + 1) if d != 0]
    digest = hmac.new(pseudonym_key(), config.seed.encode("utf-8"), hashlib.sha256).hexdigest()
    return offsets[int(digest, 16) % len(offsets)]


def _shift_dates(text: str, config: _DateShiftConfig) -> str:
    """Apply deterministic date shifting to reduce linkage risk while keeping chronology."""
    days = _shift_days(config)
    return _NUMERIC_DATE.sub(lambda match: _moved(match.group(), days), text)


def _first_version_shift_days(config: _DateShiftConfig) -> int:
    """The offset the first version of this pipeline applied before it scanned a note."""
    seeded = random.Random(int(hashlib.sha256(config.seed.encode("utf-8")).hexdigest(), 16))  # noqa: S311  (not a secret)
    return seeded.randint(config.min_days, config.max_days)


def _scan_with_dates_moved(text: str, days: int) -> list[RecognizerResult]:
    """Scan a copy of ``text`` whose numeric dates are moved; spans come back in ``text``'s positions.

    A span that starts or ends inside a moved date is widened to the whole date.
    """
    pieces: list[str] = []
    dates: list[tuple[int, int, int, int]] = []  # start and end in the copy, start and end in ``text``
    cursor = length = 0
    for match in _NUMERIC_DATE.finditer(text):
        before, moved = text[cursor : match.start()], _moved(match.group(), days)
        dates.append((length + len(before), length + len(before) + len(moved), match.start(), match.end()))
        pieces += [before, moved]
        length += len(before) + len(moved)
        cursor = match.end()
    copy = "".join([*pieces, text[cursor:]])
    if copy == text:
        return []
    copy_starts = [date[0] for date in dates]

    def back(position: int, *, is_end: bool = False) -> int:
        # The date at or before the character this boundary belongs to.
        index = bisect_right(copy_starts, position - is_end) - 1
        if index < 0:
            return position
        _, copy_end, start, end = dates[index]
        if position - is_end < copy_end:
            return end if is_end else start
        return position - (copy_end - end)

    return [
        RecognizerResult(found.entity_type, back(found.start), back(found.end, is_end=True), found.score)
        for found in analyze(copy)
    ]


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


class DetectionIncomplete(RuntimeError):
    """The text could not be scanned in full, so no result is returned."""


class UnbrokenTextTooLong(DetectionIncomplete):
    """The text's stretches without whitespace are too long to split into words in reasonable time."""


# spaCy splits text at whitespace and works on each stretch alone. On some
# stretches (a run of emoji, commas or brackets; "x's's's"; "US$US$") it
# strips one character at a time and rereads the rest, so its time grows with
# the square of the stretch. No rule says in advance which stretches are slow,
# so the sum of the squares of all stretch lengths is capped: one stretch of
# up to 4,472 characters, or twenty of 1,000. Timings are in
# presidio_service/README.md under "Detection quality".
MAX_UNBROKEN_WORK = 20_000_000


class _TimeoutWatch(logging.Handler):
    """Ends a scan when Presidio gives up on a pattern.

    Presidio catches a pattern's timeout itself and returns what the other
    patterns found. The warning it logs is the only sign that happened. The
    warning is logged in the thread doing the scan, so raising here stops that
    scan at once, before the remaining patterns run to their limits too.
    """

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self._scan = threading.local()

    def start(self) -> list[str] | None:
        """Start a record for a scan on this thread. Hand the result to ``stop``.

        A scan can start inside another one on the same thread (a log handler
        that de-identifies what it logs), so the outer scan's record is kept.
        """
        outer = getattr(self._scan, "timed_out", None)
        self._scan.timed_out = []
        return outer

    def stop(self, outer: list[str] | None) -> list[str]:
        timed_out, self._scan.timed_out = self._scan.timed_out, outer
        return timed_out

    def emit(self, record: logging.LogRecord) -> None:
        timed_out = getattr(self._scan, "timed_out", None)
        if timed_out is None or "timed out" not in str(record.msg):
            return
        # Presidio names the pattern first in its pattern warnings only.
        named = str(record.msg).startswith("Regex pattern") and record.args
        timed_out.append(f"pattern {record.args[0]}" if named else "a check outside the named patterns")
        raise DetectionIncomplete(_ran_out_of_time(timed_out))


def _ran_out_of_time(timed_out: list[str]) -> str:
    return f"Detection ran out of time on {', '.join(sorted(set(timed_out)))}."


_TIMEOUT_WATCH = _TimeoutWatch()
_PRESIDIO_LOG = logging.getLogger("presidio-analyzer")
_PRESIDIO_LOG.addHandler(_TIMEOUT_WATCH)


def _timeout_holders() -> list:
    """The loaded Presidio modules that keep a pattern time limit.

    Presidio keeps the limit in a module-level constant, and in more than one
    module: the IBAN recognizer has its own.
    """
    return [
        module
        for name, module in list(sys.modules.items())
        if name.startswith("presidio_analyzer") and hasattr(module, "REGEX_TIMEOUT_SECONDS")
    ]


def set_pattern_timeout(seconds: float) -> None:
    """Set how long one pattern may run on one text (Presidio's default is 60 s)."""
    if seconds <= 0:
        raise ValueError("The pattern timeout must be positive.")
    holders = _timeout_holders()
    if not holders:
        raise RuntimeError("No loaded Presidio module keeps a pattern time limit, so none was set.")
    for module in holders:
        module.REGEX_TIMEOUT_SECONDS = seconds


def _timeouts_would_be_seen() -> bool:
    """True while a timeout warning from Presidio can still reach the watch."""
    return (
        _PRESIDIO_LOG.isEnabledFor(logging.WARNING)
        and _TIMEOUT_WATCH in _PRESIDIO_LOG.handlers
        and not _PRESIDIO_LOG.filters
        and _TIMEOUT_WATCH.level <= logging.WARNING
        and not _TIMEOUT_WATCH.filters
        # Each module that can time out has to log to the logger being watched.
        and all(getattr(module, "logger", None) is _PRESIDIO_LOG for module in _timeout_holders())
    )


def confirm_timeouts_are_seen() -> None:
    """Force one pattern timeout through the shared analyzer and raise unless it is noticed.

    ``analyze`` learns of a timeout from a warning Presidio logs. A Presidio
    release that worded or routed that warning differently would switch the
    refusal off without any error. A service should call this once at startup,
    before it serves requests: it changes the timeout for a moment, so it must
    not run while other scans do.
    """
    # Two ways to match each "a", so the ways to match sixty of them run to
    # the trillions before the "!" rules them all out.
    probe = PatternRecognizer(
        supported_entity="TIMEOUT_PROBE", patterns=[Pattern("timeout_probe", r"(a|aa)+$", 0.01)]
    )
    analyzer = get_analyzer()
    saved = [(module, module.REGEX_TIMEOUT_SECONDS) for module in _timeout_holders()]
    set_pattern_timeout(0.01)
    outer = _TIMEOUT_WATCH.start()
    try:
        analyzer.analyze(text="a" * 60 + "!", language="en", ad_hoc_recognizers=[probe])
    except DetectionIncomplete:
        pass  # the watch stopping the scan, which is what is being checked
    finally:
        seen = _TIMEOUT_WATCH.stop(outer)
        for module, seconds in saved:
            module.REGEX_TIMEOUT_SECONDS = seconds
    # Any timeout seen proves the warning arrives; on a busy machine a stock
    # pattern can run out of its hundredth of a second before the probe does.
    if not seen or not _timeouts_would_be_seen():
        raise RuntimeError(
            "A forced pattern timeout went unnoticed, so a scan cut short would be returned as complete. "
            "Check the 'presidio-analyzer' logger and the installed Presidio version."
        )


def analyze(text: str, language: str = "en") -> list[RecognizerResult]:
    """Scan ``text`` with the shared analyzer, or raise if the scan was cut short.

    A result that lacks one pattern's matches looks complete and is not, so it
    is never returned.
    """
    if not _timeouts_would_be_seen():
        raise RuntimeError(
            "Pattern timeouts would go unseen: the 'presidio-analyzer' logger or this package's handler on it "
            "is silenced below WARNING, filtered, removed or replaced."
        )
    stretches = [len(stretch) for stretch in text.split()]
    if sum(length * length for length in stretches) > MAX_UNBROKEN_WORK:
        raise UnbrokenTextTooLong(
            f"The text has stretches with no whitespace that are too long to scan in reasonable time; "
            f"the longest is {max(stretches):,} characters."
        )
    outer = _TIMEOUT_WATCH.start()
    try:
        results = get_analyzer().analyze(text=text, language=language)
    finally:
        timed_out = _TIMEOUT_WATCH.stop(outer)
    if timed_out:
        # Reached only when something between Presidio and here swallowed the
        # watch's exception: the scan ran on, and its result is still partial.
        raise DetectionIncomplete(_ran_out_of_time(timed_out))
    return results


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
    1. Rare disease redaction for quasi-identifier suppression.
    2. Presidio NER + pattern recognizers for direct identifiers.
    3. Deterministic date shifting for any numeric date nothing flagged (small
       data distortion preserving sequence utility).

    A note with numeric dates in it is scanned twice, so it takes about twice
    as long as ``deidentify``.

    What is found does not depend on the process key. It can still depend on
    ``patient_scope_seed``, as it always has: the seed sets where the second
    scan puts the dates, and a name beside a date is occasionally read at
    one offset and not at another.
    """
    config = _DateShiftConfig(seed=patient_scope_seed)
    preprocessed_text = _remove_rare_disease_terms(text)

    # Whether spaCy reads a name can turn on the digits of a date beside it,
    # so what is found must not depend on the key that decides how far the
    # dates end up moved. The note is scanned as written, and again with its
    # dates where the first version of this pipeline put them before scanning,
    # so nothing that version caught is missed. Everything either scan finds
    # is removed.
    found = list(analyze(preprocessed_text))
    found += _scan_with_dates_moved(preprocessed_text, _first_version_shift_days(config))

    # A date that a span only partly covers goes whole: its other digits would
    # otherwise stay as written.
    covered = bytearray(len(preprocessed_text))
    for span in found:
        covered[span.start : span.end] = b"\x01" * len(covered[span.start : span.end])
    for match in _NUMERIC_DATE.finditer(preprocessed_text):
        if any(covered[match.start() : match.end()]):
            found.append(RecognizerResult("DATE_TIME", match.start(), match.end(), 1.0))

    result = get_anonymizer().anonymize(
        text=preprocessed_text,
        analyzer_results=found,
        operators=_build_operators(),
    )
    # Dates nothing flagged are still moved, by an offset only the key gives.
    return _shift_dates(result.text, config)
