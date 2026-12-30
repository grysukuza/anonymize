"""De-identification toolkit on the Presidio backend.

The API follows `maziyarpanahi/openmed` (https://github.com/maziyarpanahi/openmed)
without its Hugging Face / MLX models: detection is Presidio plus the pattern
recognizers in ``recognizers.py``.

Public API
----------
- ``PiiEntity``      : one detection (label, text, span, score).
- ``extract_pii``    : detect PII and return disjoint ``PiiEntity`` objects.
- ``replace_spans``  : rebuild text with each detection swapped out.
- ``deidentify``     : remove PII via mask | replace | hash | shift_dates.
- ``BatchProcessor`` : run extract/deidentify over many documents.
"""

from __future__ import annotations

from collections.abc import Callable, ItemsView, Iterable, Iterator, KeysView, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta
import hashlib
import hmac
from itertools import chain, islice
import re
import string
import threading

from .core import get_analyzer
from .keys import pseudonym_key

try:  # Faker supplies the synthetic values for method="replace".
    from faker import Faker

    _FAKER_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    Faker = None  # type: ignore[assignment]
    _FAKER_AVAILABLE = False


DEIDENTIFY_METHODS: tuple[str, ...] = ("mask", "replace", "hash", "shift_dates")

# Date formats ``shift_dates`` can parse.
_DATE_FORMATS: tuple[str, ...] = (
    "%m/%d/%Y", "%m/%d/%y", "%Y-%m-%d", "%d-%m-%Y",
    "%B %d, %Y", "%b %d, %Y", "%d %B %Y", "%d %b %Y",
)

_DATE_LABELS: frozenset[str] = frozenset({"DATE_TIME", "DATE"})
_FAKE_DATE_FIRST = date(1950, 1, 1).toordinal()
_FAKE_DATE_LAST = date(2020, 12, 31).toordinal()

# Labels spaCy's statistical model produces. When one ties with a pattern
# recognizer on the same span, the pattern's label wins: Presidio returns
# tied results in hash order, so without this an SSN was "DATE_TIME" in some
# processes and "US_SSN" in others.
_STATISTICAL_LABELS: frozenset[str] = frozenset({"DATE_TIME", "DATE", "PERSON", "LOCATION", "NRP", "ORGANIZATION"})

# Two single-character documents in a row mean a string was iterated by
# mistake: iter(note), list(note) or a note chained after real documents.
_CHARACTER_RUN_LIMIT = 2


@dataclass(frozen=True)
class PiiEntity:
    """A single detected PII span, shaped like OpenMed's entity."""

    label: str
    text: str
    start: int
    end: int
    score: float

    def to_dict(self) -> dict:
        return asdict(self)


# Faker instances are moderately expensive to construct, so each thread keeps
# one. Not shared across threads: _fake_value reseeds then draws, and another
# thread reseeding in between would break per-value determinism.
_FAKER_LOCAL = threading.local()


def _get_faker():
    if not _FAKER_AVAILABLE:
        return None
    faker = getattr(_FAKER_LOCAL, "faker", None)
    if faker is None:
        faker = _FAKER_LOCAL.faker = Faker()
    return faker


def _smart_merge(entities: list[PiiEntity], text: str) -> list[PiiEntity]:
    """Merge same-label spans that overlap or are separated only by whitespace.

    Recognizers often split one logical entity, such as a full name, into
    adjacent fragments.
    """
    if not entities:
        return []

    ordered = sorted(entities, key=lambda e: (e.start, e.end))
    merged: list[PiiEntity] = [ordered[0]]

    for current in ordered[1:]:
        last = merged[-1]
        gap = text[last.end : current.start]
        overlapping = current.start <= last.end
        # Two dates separated only by whitespace (a column of visit dates) are
        # separate values; joining them would make them unshiftable.
        whitespace_gap = gap.strip() == "" and current.label not in _DATE_LABELS
        if current.label == last.label and (overlapping or whitespace_gap):
            new_end = max(last.end, current.end)
            merged[-1] = PiiEntity(
                label=last.label,
                text=text[last.start : new_end],
                start=last.start,
                end=new_end,
                score=max(last.score, current.score),
            )
        else:
            merged.append(current)

    return merged


def _trust(entity: PiiEntity) -> tuple:
    """Total order used to pick the label of an overlapping cluster."""
    return (entity.score, entity.end - entity.start, entity.label not in _STATISTICAL_LABELS, entity.label)


def _resolve_overlaps(entities: list[PiiEntity], text: str) -> list[PiiEntity]:
    """Collapse overlapping spans into one entity covering their union.

    Recognizers emit overlapping detections of different labels (a
    low-confidence ``URL`` over a high-confidence ``EMAIL``). Span replacement
    needs disjoint regions, but dropping a losing span would leak whatever part
    of it the winner doesn't cover, so each cluster of overlapping spans
    becomes a single span over all of them, labelled by its most trustworthy
    member (see ``_trust``).
    """
    resolved: list[PiiEntity] = []
    cluster: list[PiiEntity] = []

    def flush() -> None:
        if not cluster:
            return
        best = max(cluster, key=_trust)
        start = min(e.start for e in cluster)
        end = max(e.end for e in cluster)
        resolved.append(PiiEntity(best.label, text[start:end], start, end, best.score))
        cluster.clear()

    for ent in sorted(entities, key=lambda e: (e.start, e.end)):
        if cluster and ent.start >= max(e.end for e in cluster):
            flush()
        cluster.append(ent)
    flush()
    return resolved


def extract_pii(
    text: str,
    *,
    lang: str = "en",
    use_smart_merging: bool = True,
    entities: Sequence[str] | None = None,
    score_threshold: float = 0.0,
) -> list[PiiEntity]:
    """Detect PII in ``text`` and return :class:`PiiEntity` objects sorted by start.

    Parameters
    ----------
    text:
        Document to scan.
    lang:
        Language code passed to Presidio (default ``"en"``).
    use_smart_merging:
        Resolve overlaps and reassemble fragments so the result is disjoint
        (default ``True``).
    entities:
        Optional whitelist of entity labels to keep.
    score_threshold:
        Drop detections below this confidence.
    """
    results = get_analyzer().analyze(text=text, language=lang)

    found = [
        PiiEntity(
            label=r.entity_type,
            text=text[r.start : r.end],
            start=r.start,
            end=r.end,
            score=float(r.score),
        )
        for r in results
        if r.score >= score_threshold
        and (entities is None or r.entity_type in entities)
    ]

    if use_smart_merging:
        found = _resolve_overlaps(found, text)
        found = _smart_merge(found, text)

    return sorted(found, key=lambda e: e.start)


def replace_spans(text: str, entities: Iterable[PiiEntity], replacement_for: Callable[[PiiEntity], str]) -> str:
    """Rebuild ``text`` with each entity's span swapped for ``replacement_for(entity)``.

    Entities should be disjoint, as ``extract_pii`` returns them. If two
    overlap, the later one's remainder is dropped from the output, never kept.
    """
    parts: list[str] = []
    cursor = 0
    for ent in sorted(entities, key=lambda e: e.start):
        if ent.start >= cursor:
            parts.append(text[cursor : ent.start])
            parts.append(replacement_for(ent))
        cursor = max(cursor, ent.end)
    parts.append(text[cursor:])
    return "".join(parts)


def _mask_token(entity: PiiEntity) -> str:
    return f"[{entity.label}]"


def _hash_token(value: str, label: str, key: bytes, length: int = 32) -> str:
    # 32 hex chars = 128 bits; 32 bits collided on real SSNs at batch scale.
    digest = hmac.new(key, f"{label}:{value}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return f"[{label}_{digest[:length]}]"


def _parse_date(raw: str) -> tuple[datetime, str] | None:
    """Parse ``raw`` with a known format, returning the date and that format."""
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(raw.strip(), fmt), fmt
        except ValueError:
            continue
    return None


def _shift_date_string(raw: str, shift_days: int) -> str | None:
    """Shift a date by ``shift_days``, or return None when it can't be shifted."""
    parsed = _parse_date(raw)
    if parsed is None:
        return None
    parsed_date, fmt = parsed
    try:
        shifted = parsed_date + timedelta(days=shift_days)
    except OverflowError:
        return None
    shifted_text = shifted.strftime(fmt)
    # A whole-century shift leaves a two-digit year as it was; the caller masks.
    return None if shifted_text == raw.strip() else raw.replace(raw.strip(), shifted_text)


def _preserve_digit_layout(original: str, generated: str) -> str:
    """Pour ``generated``'s digits into ``original``'s layout of separators.

    When ``original`` holds letters (a card number merged with the URL around
    it), copying its layout would copy those letters, so ``generated`` is
    returned as it is.
    """
    if any(c.isalpha() for c in original):
        return generated
    digits = iter(c for c in generated if c.isdigit())
    return "".join(next(digits, "0") if c.isdigit() else c for c in original)


def _scramble(original: str, faker) -> str:
    """Random digits and letters in ``original``'s layout, never equal to it."""
    rnd = faker.random

    def swap(c: str) -> str:
        if c.isdigit():
            return str(rnd.randint(0, 9))
        if c.isalpha():
            return rnd.choice(string.ascii_uppercase if c.isupper() else string.ascii_lowercase)
        return c

    scrambled = "".join(swap(c) for c in original)
    if scrambled == original:
        # Shift every digit by one so a chance match cannot return the input.
        scrambled = "".join(str((int(c) + 1) % 10) if c.isdigit() else c for c in original)
    return scrambled


def _fake_date(faker, original: str) -> str:
    # A fixed range: faker.date() ends at today, so its output drifted daily
    # even under one key.
    day = date.fromordinal(faker.random.randint(_FAKE_DATE_FIRST, _FAKE_DATE_LAST))
    parsed = _parse_date(original)
    return day.strftime(parsed[1] if parsed else "%m/%d/%Y")


def _fake_other(faker, original: str) -> str:
    # An identifier keeps its shape; anything else becomes a neutral word.
    return _scramble(original, faker) if any(c.isdigit() for c in original) else faker.word()


# Synthetic value per label for method="replace"; unlisted labels use _fake_other.
_FAKE_BY_LABEL: dict[str, Callable] = {
    **dict.fromkeys(("PERSON", "NAME"), lambda f, o: f.name()),
    **dict.fromkeys(("EMAIL_ADDRESS", "EMAIL"), lambda f, o: f.email()),
    **dict.fromkeys(("PHONE_NUMBER", "PHONE"), lambda f, o: f.phone_number()),
    **dict.fromkeys(("LOCATION", "ADDRESS", "GPE"), lambda f, o: f.city()),
    **dict.fromkeys(("US_SOCIAL_SECURITY_NUMBER", "US_SSN", "SSN"), lambda f, o: f.ssn()),
    **dict.fromkeys(("DATE_TIME", "DATE"), _fake_date),
    **dict.fromkeys(("MEDICAL_RECORD_NUMBER", "MRN"), lambda f, o: f"MRN{f.numerify('######')}"),
    **dict.fromkeys(("HOSPITAL", "ORGANIZATION", "ORG"), lambda f, o: f"{f.last_name()} Medical Center"),
    "CREDIT_CARD": lambda f, o: _preserve_digit_layout(o, f.credit_card_number()),
    "URL": lambda f, o: f.url(),
    "IP_ADDRESS": lambda f, o: f.ipv6() if ":" in o else f.ipv4(),
    # Safe Harbor's own aggregate for ages over 89.
    "AGE": lambda f, o: "90+",
}


# Labels whose synthetic value is made of names, where one word of the
# original turning up again ("Dr. Martin" -> "Maureen Martin") is a leak.
_NAME_LABELS = frozenset({"PERSON", "NAME", "LOCATION", "ADDRESS", "GPE"})
_WORD = re.compile(r"[^\W\d_]{3,}")
_FAKE_DRAWS = 8


def _echoes(label: str, original: str, synthetic: str) -> bool:
    """True when ``synthetic`` gives the original away: it equals or contains
    it ("2004" inside "03/22/2004"), or, for a name or place, shares a word
    with it."""
    before, after = original.strip().casefold(), synthetic.strip().casefold()
    if before == after or (len(before) >= 3 and before in after):
        return True
    if label.upper() not in _NAME_LABELS:
        return False
    original_words = set(_WORD.findall(before))
    return any(word in original_words for word in _WORD.findall(after))


def _fake_value(label: str, original: str, faker, seed: str, key: bytes) -> str:
    """Produce a deterministic synthetic value for a label.

    Seeding per original value keeps replacements consistent within and across
    documents (the same name always maps to the same synthetic name). The seed
    is keyed with the secret pseudonym key: a plain hash of a public seed and
    the value let anyone rebuild the mapping and reverse a short identifier
    such as an SSN by trying every candidate.
    """
    if faker is None:
        return f"[{label}]"

    digest = hmac.new(key, seed.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    faker.seed_instance(int(digest, 16) % (2**32))
    make = _FAKE_BY_LABEL.get(label.upper(), _fake_other)
    # A draw can land on the original (a date in range, a common surname).
    # Draw again from the same seeded stream; the placeholder is the last resort.
    for _ in range(_FAKE_DRAWS):
        synthetic = make(faker, original)
        if not _echoes(label, original, synthetic):
            return synthetic
    return f"[{label}]"


def _replacer(method: str, *, date_shift_days: int, key: bytes, seed: str) -> Callable[[PiiEntity], str]:
    """Return the function that turns one detection into its replacement."""
    if method == "mask":
        return _mask_token
    if method == "hash":
        return lambda ent: _hash_token(ent.text, ent.label, key)
    if method == "replace":
        faker = _get_faker()
        return lambda ent: _fake_value(ent.label, ent.text, faker, seed=f"{seed}:{ent.text}", key=key)

    def shift_or_mask(ent: PiiEntity) -> str:
        is_shiftable = ent.label in _DATE_LABELS and date_shift_days
        shifted = _shift_date_string(ent.text, date_shift_days) if is_shiftable else None
        # A date we can't parse or shift must still not leak, so mask it.
        return shifted if shifted is not None else _mask_token(ent)

    return shift_or_mask


def _check_method(method: str) -> None:
    if method not in DEIDENTIFY_METHODS:
        raise ValueError(f"Unknown method {method!r}; expected one of {', '.join(DEIDENTIFY_METHODS)}")


def deidentify(
    text: str,
    *,
    method: str = "mask",
    lang: str = "en",
    date_shift_days: int = 0,
    hash_key: bytes | str | None = None,
    seed: str = "default",
    entities: Sequence[str] | None = None,
) -> str:
    """De-identify ``text`` with one of four methods.

    Methods
    -------
    ``mask``
        Replace each span with a ``[LABEL]`` placeholder.
    ``replace``
        Substitute synthetic data in the original's format (Faker; falls back
        to ``[LABEL]`` when Faker is not installed). Replacements are keyed
        with the same secret as ``hash``, so they stay stable across runs only
        when ``hash_key`` or ``ANONYMIZE_HASH_KEY`` is set.
    ``hash``
        Replace with a keyed one-way token ``[LABEL_<hmac>]`` (HMAC-SHA256,
        128 bits). Equal inputs give equal tokens. The key is ``hash_key``,
        else ``ANONYMIZE_HASH_KEY``, else a random per-process key; set one of
        the first two for tokens that stay stable across runs.
    ``shift_dates``
        Offset detected dates by ``date_shift_days`` and mask other PII. With
        no offset (``0``) dates are masked, since an unshifted date isn't
        de-identified.
    """
    _check_method(method)
    detected = extract_pii(text, lang=lang, entities=entities)
    if not detected:
        return text
    replacer = _replacer(method, date_shift_days=date_shift_days, key=pseudonym_key(hash_key), seed=seed)
    return replace_spans(text, detected, replacer)


class BatchProcessor:
    """Run a PII operation over many documents.

    ``model_name`` is accepted for OpenMed API compatibility and unused.

    Parameters
    ----------
    operation:
        ``"extract_pii"`` (default) or ``"deidentify"``.
    method:
        De-identification method used when ``operation == "deidentify"``.
    batch_size:
        Documents pulled from the input per chunk. Use :meth:`iter_texts` to
        stream results; :meth:`process_texts` collects them all into a list.
    lang:
        Forwarded to the underlying calls.
    allow_single_characters:
        Two single-character documents in a row are refused by default,
        because that is what a note split into characters looks like. Set
        this for input that really is single characters, such as a column
        of ``"M"`` and ``"F"``.
    """

    def __init__(
        self,
        *,
        operation: str = "extract_pii",
        method: str = "mask",
        model_name: str | None = None,
        batch_size: int = 16,
        lang: str = "en",
        allow_single_characters: bool = False,
        **deidentify_kwargs,
    ) -> None:
        if operation not in {"extract_pii", "deidentify", "analyze"}:
            raise ValueError(f"Unsupported operation {operation!r}")
        # Reject a bad method here, not on the first document.
        _check_method(method)
        self.operation = "extract_pii" if operation == "analyze" else operation
        self.method = method
        self.model_name = model_name
        self.batch_size = max(1, int(batch_size))
        self.lang = lang
        self.allow_single_characters = allow_single_characters
        self.deidentify_kwargs = deidentify_kwargs

    def _process_one(self, text: str):
        if not isinstance(text, str):
            # spaCy's own error for a non-string would abort the batch with a
            # message that hides which contract was broken.
            raise TypeError(f"each document must be a str, not {type(text).__name__}")
        if self.operation == "deidentify":
            return deidentify(text, method=self.method, lang=self.lang, **self.deidentify_kwargs)
        return extract_pii(text, lang=self.lang)

    def iter_texts(self, texts: Iterable[str]) -> Iterator:
        """Yield per-document results in input order as they are produced.

        Input is pulled lazily in ``batch_size`` chunks and nothing is retained
        after it is yielded, so memory stays bounded for any corpus size.

        Raises ``TypeError`` for input that is not a collection of documents:
        one string, a mapping or its keys, or a string arriving one character
        at a time. None of those characters is ever yielded.
        """
        if isinstance(texts, (str, bytes, bytearray)):
            # A lone string iterates as single characters, none of which
            # matches a name or SSN, so it came back with the PHI intact.
            raise TypeError("texts must be a collection of documents, not one string; wrap it in a list")
        if isinstance(texts, (Mapping, KeysView, ItemsView)):
            # Iterating a dict yields its keys and silently drops the notes.
            raise TypeError("texts must be a collection of documents, not a mapping or its keys; pass its values()")
        documents = iter(texts)
        if not self.allow_single_characters:
            documents = self._whole_documents(documents)
        # Pull the first document now, so input that starts as a character
        # stream is refused at this call and not at the caller's first next().
        head = list(islice(documents, 1))
        return self._results(chain(head, documents))

    @staticmethod
    def _whole_documents(documents: Iterator[str]) -> Iterator[str]:
        """Pass documents through, refusing a string that arrives as characters.

        A single-character document is held back until the next item shows
        whether it starts a run. A run means ``iter(note)``, ``list(note)`` or
        a note chained after real documents; each character would come back
        unredacted, so the run is refused before any of it is yielded.
        """
        held: list[str] = []
        for document in documents:
            if isinstance(document, str) and len(document) == 1:
                held.append(document)
                if len(held) >= _CHARACTER_RUN_LIMIT:
                    raise TypeError(
                        "texts looks like one string split into characters; pass a list of whole documents, "
                        "or allow_single_characters=True if they really are one character each"
                    )
                continue
            yield from held
            held.clear()
            yield document
        yield from held

    def _results(self, documents: Iterator[str]) -> Iterator:
        while chunk := list(islice(documents, self.batch_size)):
            for text in chunk:
                yield self._process_one(text)

    def process_texts(self, texts: Iterable[str]) -> list:
        """Process ``texts`` and return all per-document results as a list."""
        return list(self.iter_texts(texts))
