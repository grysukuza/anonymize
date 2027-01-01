"""Detection quality gate.

Scores the real engine against ``tests/corpus.py``. Needs presidio and the
``en_core_web_lg`` spaCy model.
"""

import re
import time
import unittest

try:
    import presidio_analyzer  # noqa: F401
except ImportError:  # the lightweight auth CI job doesn't install presidio
    raise unittest.SkipTest("requires presidio") from None

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
import regex

from anonymize_data import PiiEntity, anonymize_medical_text, deidentify, extract_pii
from anonymize_data.core import get_analyzer
from anonymize_data.openmed_tools import _resolve_overlaps
from anonymize_data.recognizers import SAFE_HARBOR_PATTERNS
from corpus import KNOWN_LEAKS, MUST_KEEP, MUST_REDACT, MUST_STAY, PATTERN_EXAMPLES

# Every corpus identifier must be redacted. Raise this only by fixing a miss.
MAX_LEAKS = 0
# Longest one pattern may take on 30,000 characters of padding. A linear
# pattern takes a few milliseconds; the ones this guards against took from
# one second to over a minute.
MAX_PATTERN_SECONDS = 1.0
PADDING_LENGTH = 30_000

ALL_TEXTS = list(
    dict.fromkeys([text for _, text, _ in MUST_REDACT] + [row[0] for row in MUST_KEEP] + MUST_STAY)
)


PRESIDIO_FLAGS = regex.DOTALL | regex.MULTILINE | regex.IGNORECASE  # as Presidio compiles patterns

# A hash token's digest is random hex and can spell a short identifier such as "94".
HASH_TOKEN = re.compile(r"\[[A-Z_]+_[0-9a-f]{32}\]")


def _visible_pieces(rows):
    """Yield (category, text, piece) for each identifier with three or more
    characters in a row outside every detected span. Where a row's identifier
    carries its label ("Age: 91"), only the value after the label counts."""
    for category, text, identifier in rows:
        covered = {i for entity in extract_pii(text) for i in range(entity.start, entity.end)}
        value = identifier.rsplit(": ", 1)[-1]
        run = re.compile(rf"[^\0\s]{{{min(3, len(value))},}}")
        start = text.find(identifier)
        while start >= 0:
            first = start + len(identifier) - len(value)
            visible = "".join("\0" if i in covered else text[i] for i in range(first, first + len(value)))
            if found := run.search(visible):
                yield category, text, found.group()
            start = text.find(identifier, start + 1)


class RecallTest(unittest.TestCase):
    def _leaks(self, redact):
        return [
            f"[{category}] {text!r}"
            for category, text, identifier in MUST_REDACT
            if identifier in HASH_TOKEN.sub("[TOKEN]", redact(text))
        ]

    def test_every_method_redacts_every_corpus_identifier(self):
        for method in ("mask", "replace", "hash", "shift_dates"):
            with self.subTest(method=method):
                options = {"method": method, "date_shift_days": 30, "hash_key": "k"}
                leaks = self._leaks(lambda t, o=options: deidentify(t, **o))
                self.assertLessEqual(len(leaks), MAX_LEAKS, "\n".join(leaks))

    def test_one_shot_pipeline_redacts_every_corpus_identifier(self):
        leaks = self._leaks(anonymize_medical_text)
        self.assertLessEqual(len(leaks), MAX_LEAKS, "\n".join(leaks))

    def test_no_piece_of_an_identifier_is_left_outside_the_detected_spans(self):
        # "#BIO-[ID]" for "BIO-2291847" passes a whole-string check and still
        # shows part of the identifier.
        leaks = [f"[{category}] {text!r}: {piece!r}" for category, text, piece in _visible_pieces(MUST_REDACT)]
        self.assertLessEqual(len(leaks), MAX_LEAKS, "\n".join(leaks))

    def test_an_age_of_ninety_becomes_the_safe_harbor_aggregate(self):
        # "90+" is the category Safe Harbor allows, and it holds the digits
        # "90", so this age cannot be a MUST_REDACT row.
        self.assertEqual(deidentify("Age: 90", method="mask"), "Age: [AGE]")
        self.assertEqual(deidentify("Age: 90", method="replace", hash_key="k"), "Age: 90+")
        self.assertEqual(deidentify("Age: 97", method="replace", hash_key="k"), "Age: 90+")

    def test_known_leaks_still_leak(self):
        fixed = [row for row in KNOWN_LEAKS if not list(_visible_pieces([row])) and row[2] not in deidentify(row[1])]
        self.assertEqual(fixed, [], "no longer leaking; move to MUST_REDACT")


class NeverLessThanStockTest(unittest.TestCase):
    """The engine must detect everything stock Presidio and the two patterns
    this project started with detect. A rewrite of the MRN pattern once
    dropped ``MRN #: SJH0048817``, which the original caught."""

    ORIGINAL_PATTERNS = (
        ("MEDICAL_RECORD_NUMBER", r"\b(?:MRN|Medical Record Number)[:#\s-]*[A-Z0-9]{6,12}\b", 0.9),
        (
            "HOSPITAL",
            r"\b(?:General Hospital|St\. Mary's Hospital|City Clinic|Northwestern Memorial Hospital"
            r"|University of Chicago)\b",
            0.85,
        ),
    )

    @classmethod
    def setUpClass(cls):
        # Shares the loaded spaCy model, so both engines see the same entities.
        cls.stock = AnalyzerEngine(nlp_engine=get_analyzer().nlp_engine)
        for entity, pattern, score in cls.ORIGINAL_PATTERNS:
            recognizer = PatternRecognizer(supported_entity=entity, patterns=[Pattern(entity, pattern, score)])
            cls.stock.registry.add_recognizer(recognizer)

    def test_every_character_stock_presidio_detects_is_still_detected(self):
        for text in ALL_TEXTS:
            stock = {i for r in self.stock.analyze(text=text, language="en") for i in range(r.start, r.end)}
            ours = {i for e in extract_pii(text) for i in range(e.start, e.end)}
            missing = "".join(text[i] for i in sorted(stock - ours))
            self.assertEqual(missing.strip(), "", f"{missing!r} no longer detected in {text!r}")


class ClinicalDetailTest(unittest.TestCase):
    def test_every_fact_recorded_as_kept_is_kept(self):
        lost = []
        for text, kept, _ in MUST_KEEP:
            out = deidentify(text, method="mask")
            lost += [f"{fact!r} in {text!r}" for fact in kept if fact not in out]
        self.assertEqual(lost, [])

    def test_facts_recorded_as_lost_are_still_lost(self):
        back = []
        for text, _, lost in MUST_KEEP:
            out = deidentify(text, method="mask")
            back += [f"{fact!r} in {text!r}" for fact in lost if fact in out]
        self.assertEqual(back, [], "kept now; move from the lost column to the kept one")

    def test_text_with_nothing_to_redact_comes_back_unchanged(self):
        for text in MUST_STAY:
            with self.subTest(text=text):
                self.assertEqual(deidentify(text, method="mask"), text)


class PatternExamplesTest(unittest.TestCase):
    """Each pattern finds the value in its own example, so a pattern cannot be
    deleted or weakened while every other test passes."""

    def test_every_pattern_has_an_example(self):
        self.assertEqual(sorted(PATTERN_EXAMPLES), sorted(name for _, name, _, _ in SAFE_HARBOR_PATTERNS))

    def test_every_pattern_finds_the_value_in_its_example(self):
        for _, name, pattern, _ in SAFE_HARBOR_PATTERNS:
            text, value = PATTERN_EXAMPLES[name]
            found = [match.group() for match in regex.compile(pattern, PRESIDIO_FLAGS).finditer(text)]
            self.assertIn(value, found, name)


class DeviceSerialTest(unittest.TestCase):
    def test_serial_values_keep_adjacent_clinical_facts(self):
        note = "Hearing aid SERIAL:\t5XQ-7R642. Tinnitus improved."
        self.assertEqual(deidentify(note, method="mask"), "Hearing aid SERIAL:\t[DEVICE_ID]. Tinnitus improved.")

    def test_serial_columns_do_not_affect_other_cells_or_the_next_table(self):
        headings = "  | Device | SERIAL | Finding |\r\n  | --- | :---: | --- |\r\n"
        rows = "  | CGM transmitter |  8GK4T2  | Skin intact |\r\n  | Hearing aid \\| monitor | 2NL6F9 | No edema |\r\n"
        next_table = (
            "| Device | Model | Finding |\r\n| --- | --- | --- |\r\n| Infusion pump | 2GX7L5 | Alarm resolved |"
        )
        note = headings + rows + next_table
        self.assertEqual([entity.text for entity in extract_pii(note)], ["8GK4T2", "2NL6F9"])
        # In this context spaCy can win the label for an overlapping span.
        masked = re.sub(r"\[[A-Z_]+\]", "[MASKED]", deidentify(note, method="mask"))
        expected = rows.replace("8GK4T2", "[MASKED]").replace("2NL6F9", "[MASKED]")
        self.assertEqual(masked, headings + expected + next_table)

    def test_serial_in_an_ordinary_data_cell_does_not_become_a_header(self):
        note = "| Device | Reading type | Finding |\n| --- | --- | --- |\n"
        note += "| CGM transmitter | Serial | Skin intact |\n| Infusion pump | 2GX7L5 | Alarm resolved |"
        self.assertEqual(deidentify(note, method="mask"), note)


def _padding():
    """Texts built to make a careless pattern scan the same characters again
    and again: one short unit repeated, alone, after a label, or before a
    real value."""
    units = (
        "Aa-", "A-", "AA-", "Aa'", "A&", "Aa.", "Pt-", "PT-", "Son-", "MRN-", "id-", "DL-", "ref-", "udi-",
        "plate-", "NPI-", "MBI-", "acct-", "chart-", "mr#-", "subject-", "imei-", "tag#-", "serial ", "sn ",
        "A1-", "A1", "0a", "a.", "a-", "a@", "a.a@a", "www.", "www.a ", "1 ", "12/", "1/", "1/1 ", "1.", "9",
        "95 ", "95-", "Dr ", "Name: ", "Name:", "pain ", "pain: ", "bp  :  ", "A ", "A. ", "St. ", "Aa Aa, ",
        "Aa, ", "AA ", "Aa ", "Ab ", "1 A ", "1 N A ", "1 AAA ", "1\t", "zip ", "Ohio ", "street 1 ", "P.O. ",
        "ext ", "ssn ", "Aa County ", "Memorial ", "Aa Memorial ", "Christmas ", "New Year", "turned ",
        "Aa-Aa ", "A'a ", "at ", "@", "@abc", "-", ":", "#", ".", "(", "_", " :", " ", "\n", "\t", "\r\n",
        " \t\n", "\u00a0", "(01)", "a dot ", "x.png ", "a/", "| Aa, Bb ", "Aa\tBb\t12345\t01/02\tCc Dd\n",
    )
    framed = (
        ("Patient", " ", "x"), ("Name:", "\n", "value"), ("license plate", "\t", "x"), ("MRN", ":", ""),
        ("MRN", " ", "x"), ("zip", " ", "x"), ("Ohio", " ", "x"), ("street", " ", "x"), ("PO", " ", "x"),
        ("ssn", " ", "x"), ("New", " ", "x"), ("1 ", "AB ", ""), ("1 ", "Aa. ", ""), ("Dr ", "Aa-", ""),
        ("at ", "Aa-", ""), ("serial ", "A1", ""), ("serial ", "A-", "1"), ("id A123 ", "1234 ", ""),
        ("1JAN", "A", ""), ("age at ", "a", ""), ("social", " ", "security x"), ("x@", "a.", ""),
        ("www", ".a", ""), ("https://", "a", ""), ("id", " :", ""), ("", "Aa-", "a, AK"),
        ("", "Aa-", "a County"), ("", "Aa-", "a Aa, MD"), ("", "AA-", "A TX 12345"), ("", "a.", "@"),
        ("", "A-", " Hospital"), ("", "Aa ", "Hospital"), ("", "a.", ".png"),
    )
    for unit in units:
        yield (unit * (PADDING_LENGTH // len(unit) + 1))[:PADDING_LENGTH]
    for head, unit, tail in framed:
        yield head + (unit * (PADDING_LENGTH // len(unit) + 1))[:PADDING_LENGTH] + tail


class PatternSpeedTest(unittest.TestCase):
    def test_no_pattern_slows_down_on_runs_of_padding(self):
        texts = list(_padding())
        for _, name, pattern, _ in SAFE_HARBOR_PATTERNS:
            compiled = regex.compile(pattern, PRESIDIO_FLAGS)
            for text in texts:
                started = time.perf_counter()
                list(compiled.finditer(text))
                taken = time.perf_counter() - started
                self.assertLess(taken, MAX_PATTERN_SECONDS, f"{name} on {text[:14]!r}...{text[-10:]!r}")


class DeterminismTest(unittest.TestCase):
    def test_tied_overlap_gets_the_pattern_label_in_either_order(self):
        text = "SSN 219-09-9931 verified."
        ssn = PiiEntity("US_SSN", "219-09-9931", 4, 15, 0.85)
        as_date = PiiEntity("DATE_TIME", "219-09-9931", 4, 15, 0.85)
        for cluster in ([ssn, as_date], [as_date, ssn]):
            [merged] = _resolve_overlaps(cluster, text)
            self.assertEqual(merged.label, "US_SSN")


class ContextLookupTest(unittest.TestCase):
    def test_bisecting_lookup_matches_presidios_linear_scan(self):
        from presidio_analyzer.context_aware_enhancers import LemmaContextAwareEnhancer

        from anonymize_data.core import _BisectingContextEnhancer

        text = "Patient John Smith, SSN 126-48-6789, was seen at St. Mary's Hospital on 03/15/2024."
        artifacts = get_analyzer().nlp_engine.process_text(text, "en")
        fast = _BisectingContextEnhancer()
        for start in range(len(text)):
            expected = LemmaContextAwareEnhancer._find_index_of_match_token(
                "w", start, artifacts.tokens, artifacts.tokens_indices
            )
            actual = fast._find_index_of_match_token("w", start, artifacts.tokens, artifacts.tokens_indices)
            self.assertEqual(actual, expected, start)
        with self.assertRaises(ValueError):
            fast._find_index_of_match_token("w", len(text) + 5, artifacts.tokens, artifacts.tokens_indices)

    def test_the_spacy_pipes_that_shape_entities_stay_on(self):
        # The parser too: it sets the sentence boundaries the entity recognizer respects.
        pipes = get_analyzer().nlp_engine.nlp["en"].pipe_names
        for needed in ("tagger", "parser", "lemmatizer", "ner"):
            self.assertIn(needed, pipes)


if __name__ == "__main__":
    unittest.main()
