"""Regressions for two PHI leaks: reversible "replace" output, and a lone
string passed to BatchProcessor coming back unredacted.

Detection is stubbed, so these run without the spaCy model; they still need
presidio (imported by the package) and Faker.
"""

import unittest
from unittest import mock

try:
    import faker  # noqa: F401
    import presidio_analyzer  # noqa: F401
except ImportError:  # the lightweight auth CI job installs neither
    raise unittest.SkipTest("requires presidio and faker") from None

import importlib.util
import itertools
from pathlib import Path

from anonymize_data import BatchProcessor, PiiEntity, deidentify, openmed_tools, replace_spans

TEXT = "SSN 126-48-6789."


def _detect(text, **_kwargs):
    i = text.find("126-48-6789")
    return [PiiEntity(label="US_SSN", text="126-48-6789", start=i, end=i + 11, score=1.0)] if i >= 0 else []


class ReplaceIsKeyedTest(unittest.TestCase):
    def test_replacement_cannot_be_rebuilt_without_the_key(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect):
            out = deidentify(TEXT, method="replace", hash_key=b"secret-a")
            # An attacker who knows the public default seed but not the key
            # gets a different mapping, so trying candidates finds nothing.
            guess = deidentify(TEXT, method="replace", hash_key=b"secret-b")
        self.assertNotIn("126-48-6789", out)
        self.assertNotEqual(out, guess)

    def test_replacement_is_stable_under_the_same_key(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect):
            a = deidentify(TEXT, method="replace", hash_key=b"k")
            b = deidentify(TEXT, method="replace", hash_key=b"k")
        self.assertEqual(a, b)


class BatchRejectsALoneStringTest(unittest.TestCase):
    def test_one_string_is_refused_not_processed_by_character(self):
        processor = BatchProcessor(operation="deidentify", method="mask")
        with self.assertRaises(TypeError):
            processor.process_texts("John Smith, SSN 126-48-6789")
        with self.assertRaises(TypeError):
            list(processor.iter_texts(b"bytes too"))

    def test_iter_texts_refuses_a_string_at_the_call_not_on_first_next(self):
        processor = BatchProcessor(operation="deidentify", method="mask")
        with self.assertRaises(TypeError):
            processor.iter_texts("John Smith, SSN 126-48-6789")

    def test_a_string_split_into_characters_is_refused_at_the_call(self):
        note = "Patient John Smith, SSN 126-48-6789."
        processor = BatchProcessor(operation="deidentify", method="mask")
        wrappers = (iter(note), list(note), (c for c in note), itertools.chain.from_iterable([note]), map(str, note))
        for wrapped in wrappers:
            with self.assertRaises(TypeError):
                processor.iter_texts(wrapped)

    def test_a_short_string_split_into_characters_is_refused_too(self):
        processor = BatchProcessor(operation="deidentify", method="mask")
        for short in ("Kim", "Lee", "93"):
            with self.subTest(short=short), self.assertRaises(TypeError):
                processor.iter_texts(list(short))

    def test_a_note_chained_after_real_documents_yields_none_of_its_characters(self):
        note = "Kim, SSN 126-48-6789."
        processor = BatchProcessor(operation="deidentify", method="mask")
        for prefix in ([TEXT], [""], [TEXT, TEXT, TEXT]):
            produced = []
            with (
                self.subTest(prefix=prefix),
                mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect),
                self.assertRaises(TypeError),
            ):
                for result in processor.iter_texts(itertools.chain(prefix, note)):
                    produced.append(result)
            # Documents are pulled a batch at a time, so the refusal can come
            # before the real ones are returned. It never comes after a character.
            self.assertLessEqual(len(produced), len(prefix))
            self.assertEqual([result for result in produced if len(result) == 1], [])

    def test_a_mapping_or_its_keys_is_refused_instead_of_processing_the_keys(self):
        notes = {"John Smith": TEXT}
        for wrong in (notes, notes.keys(), notes.items()):
            with self.assertRaises(TypeError):
                BatchProcessor(operation="deidentify").process_texts(wrong)

    def test_the_values_of_a_mapping_are_documents(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect):
            out = BatchProcessor(operation="deidentify").process_texts({"note-1": TEXT}.values())
        self.assertEqual(out, ["SSN [US_SSN]."])

    def test_a_non_string_document_is_refused(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect), self.assertRaises(TypeError):
            BatchProcessor(operation="deidentify").process_texts([TEXT, None])

    def test_single_characters_are_processed_when_the_caller_says_they_are_documents(self):
        column = ["M", "F", "M"]
        with self.assertRaises(TypeError):
            BatchProcessor(operation="deidentify").process_texts(column)
        allowed = BatchProcessor(operation="deidentify", allow_single_characters=True)
        self.assertEqual(allowed.process_texts(column), column)

    def test_one_single_character_document_between_others_is_processed(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect):
            out = BatchProcessor(operation="deidentify").process_texts(["Y", TEXT, "N"])
        self.assertEqual(out, ["Y", "SSN [US_SSN].", "N"])

    def test_a_bad_method_fails_at_construction(self):
        with self.assertRaises(ValueError):
            BatchProcessor(operation="deidentify", method="nope")

    def test_a_list_of_documents_still_works(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect):
            out = BatchProcessor(operation="deidentify", method="mask").process_texts([TEXT])
        self.assertEqual(out, ["SSN [US_SSN]."])


class ReplaceNeverCopiesTheOriginalTest(unittest.TestCase):
    def test_card_number_merged_with_a_url_does_not_keep_the_url(self):
        url = "https://pay.example.org/john-smith/4111111111111111"
        text = f"Paid at {url} today."
        span = PiiEntity("CREDIT_CARD", url, text.index(url), text.index(url) + len(url), 1.0)
        with mock.patch.object(openmed_tools, "extract_pii", return_value=[span]):
            out = deidentify(text, method="replace", hash_key=b"k")
        self.assertNotIn("john-smith", out)
        self.assertNotIn("pay.example.org", out)

    def test_card_number_keeps_its_separators(self):
        self.assertEqual(
            openmed_tools._preserve_digit_layout("4111-1111-1111-1111", "5500005555555559"), "5500-0055-5555-5559"
        )

    def test_scrambled_identifier_never_equals_the_original(self):
        class _FixedRandom:
            """Returns the original characters, the worst case for a scramble."""

            def __init__(self, text):
                self._chars = iter(text)

            def randint(self, _low, _high):
                return int(next(self._chars))

            def choice(self, _alphabet):
                return next(self._chars)

        class _Faker:
            random = _FixedRandom("94110")

        self.assertNotEqual(openmed_tools._scramble("94110", _Faker()), "94110")

    def test_a_synthetic_value_that_lands_on_the_original_is_drawn_again(self):
        # Under key "k" the first draw for each of these was the original
        # itself, or a name holding the original surname.
        originals = (
            ("DATE_TIME", "1961-10-29"),
            ("DATE_TIME", "May 18, 1969"),
            ("DATE_TIME", "April 19, 1983"),
            ("DATE_TIME", "11/25/93"),
            ("DATE_TIME", "26 Jun 2019"),
            ("PERSON", "Martin"),
        )
        for label, original in originals:
            with self.subTest(original=original):
                text = f"Seen {original} in clinic."
                span = PiiEntity(label, original, 5, 5 + len(original), 1.0)
                with mock.patch.object(openmed_tools, "extract_pii", return_value=[span]):
                    out = deidentify(text, method="replace", hash_key="k")
                self.assertNotIn(original, out)

    def test_what_counts_as_giving_the_original_away(self):
        echoes = openmed_tools._echoes
        self.assertTrue(echoes("DATE_TIME", "2004", "03/22/2004"))  # the year is still there
        self.assertTrue(echoes("PERSON", "Joann", "Joanna Rangel"))
        self.assertTrue(echoes("PERSON", "Dr. Martin", "Maureen Martin"))
        self.assertTrue(echoes("LOCATION", "Springfield, IL", "Lake Springfield"))
        self.assertFalse(echoes("PERSON", "Ann Lee", "Bo Park"))
        # Shared words only matter in names: every synthetic facility is a "... Medical Center".
        self.assertFalse(echoes("HOSPITAL", "Mercy Medical Center", "Ortiz Medical Center"))
        self.assertFalse(echoes("AGE", "90", "90+"))  # the Safe Harbor aggregate

    def test_the_label_placeholder_is_used_when_every_draw_gives_the_original_away(self):
        class _Faker:
            def seed_instance(self, _seed):
                pass

            def name(self):
                return "Maureen Martin"

        out = openmed_tools._fake_value("PERSON", "Martin", _Faker(), seed="s", key=b"k")
        self.assertEqual(out, "[PERSON]")

    def test_a_date_shift_that_changes_nothing_is_masked(self):
        # A hundred years on, a two-digit year reads the same.
        out = deidentify("DOB 03/14/47", method="shift_dates", date_shift_days=36524, hash_key="k")
        self.assertNotIn("03/14/47", out)

    def test_a_lone_surrogate_in_a_detected_value_does_not_abort_the_document(self):
        text = "Patient Ann\ud800Lee seen."
        span = PiiEntity("PERSON", "Ann\ud800Lee", 8, 15, 1.0)
        for method in ("hash", "replace"):
            with mock.patch.object(openmed_tools, "extract_pii", return_value=[span]):
                self.assertNotIn("Lee", deidentify(text, method=method, hash_key="k"))


class ReplaceIsStableOverTimeTest(unittest.TestCase):
    def test_fake_date_does_not_depend_on_todays_date(self):
        entity = PiiEntity("DATE_TIME", "01/02/1980", 4, 14, 0.85)
        text = "DOB 01/02/1980."
        with mock.patch.object(openmed_tools, "extract_pii", return_value=[entity]):
            today = deidentify(text, method="replace", hash_key=b"k")
            with mock.patch("faker.providers.date_time.datetime") as fake_clock:
                fake_clock.now.side_effect = AssertionError("replacement read the clock")
                later = deidentify(text, method="replace", hash_key=b"k")
        self.assertEqual(today, later)
        self.assertNotIn("01/02/1980", today)


class DefaultKeyTest(unittest.TestCase):
    def _load_keys_module(self, env):
        path = Path(openmed_tools.__file__).with_name("keys.py")
        spec = importlib.util.spec_from_file_location("keys_under_test", path)
        module = importlib.util.module_from_spec(spec)
        with mock.patch.dict("os.environ", env, clear=True):
            spec.loader.exec_module(module)
        return module

    def test_default_key_is_random_per_process_never_a_constant(self):
        first = self._load_keys_module({}).pseudonym_key()
        second = self._load_keys_module({}).pseudonym_key()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 32)

    def test_environment_key_and_explicit_key_are_honoured(self):
        module = self._load_keys_module({"ANONYMIZE_HASH_KEY": "from-env"})
        self.assertEqual(module.pseudonym_key(), b"from-env")
        self.assertEqual(module.pseudonym_key("explicit"), b"explicit")
        self.assertEqual(module.pseudonym_key(b""), b"from-env")
        # A key of spaces is as guessable as none.
        self.assertEqual(module.pseudonym_key("   "), b"from-env")
        self.assertEqual(module.pseudonym_key(b" \t"), b"from-env")

    def test_a_blank_environment_key_counts_as_unset(self):
        first = self._load_keys_module({"ANONYMIZE_HASH_KEY": "   "}).pseudonym_key()
        second = self._load_keys_module({"ANONYMIZE_HASH_KEY": "   "}).pseudonym_key()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 32)


class ReplaceSpansTest(unittest.TestCase):
    def test_overlapping_entities_never_leave_original_text_between_them(self):
        text = "abcdefghij"
        entities = [PiiEntity("A", "bcdef", 1, 6, 1.0), PiiEntity("B", "defgh", 3, 8, 1.0)]
        self.assertEqual(replace_spans(text, entities, lambda e: f"<{e.label}>"), "a<A>ij")


class ReplacementByLabelTest(unittest.TestCase):
    """Each label must produce its own kind of value, not just any value."""

    # (label, original, pattern the replacement must fully match)
    CASES = [
        ("PERSON", "Zelda Quintrell", r"[A-Z][\w.' -]+ [\w.' -]+"),
        ("EMAIL_ADDRESS", "zq@clinic.example", r"[^@\s]+@[^@\s]+\.[a-z]+"),
        ("PHONE_NUMBER", "555-123-4567", r"[\d().+x -]{7,}"),
        ("LOCATION", "Fairbourne", r"[A-Z][\w.' -]+"),
        ("US_SSN", "126-48-6789", r"\d{3}-\d{2}-\d{4}"),
        ("CREDIT_CARD", "4111-1111-1111-1111", r"\d{4}-\d{4}-\d{4}-\d{4}"),
        ("DATE_TIME", "2024-03-15", r"\d{4}-\d{2}-\d{2}"),
        ("DATE_TIME", "the ides of March", r"\d{2}/\d{2}/\d{4}"),
        ("URL", "https://example.org/u/zquintrell", r"https?://\S+"),
        ("IP_ADDRESS", "203.0.113.77", r"\d{1,3}(\.\d{1,3}){3}"),
        ("IP_ADDRESS", "2001:db8::1", r"[0-9a-f:]+:[0-9a-f:]+"),
        ("MEDICAL_RECORD_NUMBER", "MRN789012", r"MRN\d{6}"),
        ("HOSPITAL", "Lakeshore Mercy Hospital", r".+ Medical Center"),
        ("SOMETHING_ELSE", "zzqx-unlisted", r"[A-Za-z]+"),
    ]
    ALIASES = [
        ("NAME", "PERSON"),
        ("EMAIL", "EMAIL_ADDRESS"),
        ("PHONE", "PHONE_NUMBER"),
        ("ADDRESS", "LOCATION"),
        ("GPE", "LOCATION"),
        ("SSN", "US_SSN"),
        ("US_SOCIAL_SECURITY_NUMBER", "US_SSN"),
        ("DATE", "DATE_TIME"),
        ("MRN", "MEDICAL_RECORD_NUMBER"),
        ("ORGANIZATION", "HOSPITAL"),
        ("ORG", "HOSPITAL"),
    ]

    def _fake(self, label, original):
        return openmed_tools._fake_value(label, original, openmed_tools._get_faker(), seed=f"s:{original}", key=b"k")

    def test_every_label_gets_its_own_kind_of_value(self):
        import re

        for label, original, shape in self.CASES:
            with self.subTest(label=label, original=original):
                value = self._fake(label, original)
                self.assertRegex(value, re.compile(rf"\A(?:{shape})\Z"))
                self.assertNotEqual(value, original)
                self.assertEqual(value, self._fake(label, original))

    def test_aliases_and_lower_case_labels_use_the_same_branch(self):
        original = "2024-03-15"
        for alias, canonical in self.ALIASES:
            with self.subTest(alias=alias):
                self.assertEqual(self._fake(alias, original), self._fake(canonical, original))
                self.assertEqual(self._fake(alias.lower(), original), self._fake(canonical, original))

    def test_each_label_draws_from_its_own_faker_provider(self):
        class _Provider:
            """Stands in for Faker: every provider returns its own name."""

            def seed_instance(self, _seed):
                pass

            def __getattr__(self, provider):
                return lambda *args, **kwargs: f"<{provider}>"

        expected = {
            "PERSON": "<name>",
            "EMAIL_ADDRESS": "<email>",
            "PHONE_NUMBER": "<phone_number>",
            "LOCATION": "<city>",
            "US_SSN": "<ssn>",
            "URL": "<url>",
            "AGE": "90+",
            "MEDICAL_RECORD_NUMBER": "MRN<numerify>",
            "HOSPITAL": "<last_name> Medical Center",
            "SOMETHING_ELSE": "<word>",
        }
        for label, value in expected.items():
            with self.subTest(label=label):
                got = openmed_tools._fake_value(label, "the ides of March", _Provider(), seed="s", key=b"k")
                self.assertEqual(got, value)
        self.assertEqual(openmed_tools._fake_value("IP_ADDRESS", "203.0.113.77", _Provider(), "s", b"k"), "<ipv4>")
        self.assertEqual(openmed_tools._fake_value("IP_ADDRESS", "2001:db8::1", _Provider(), "s", b"k"), "<ipv6>")

    def test_different_values_get_different_replacements_and_equal_values_the_same(self):
        # " | " cannot occur in a synthetic name, unlike ". " ("Dr. ...").
        text = "Ann Lee | Bo Park | Ann Lee"
        spans = [
            PiiEntity("PERSON", "Ann Lee", 0, 7, 1.0),
            PiiEntity("PERSON", "Bo Park", 10, 17, 1.0),
            PiiEntity("PERSON", "Ann Lee", 20, 27, 1.0),
        ]
        with mock.patch.object(openmed_tools, "extract_pii", return_value=spans):
            first, second, third = deidentify(text, method="replace", hash_key=b"k").split(" | ")
        self.assertNotEqual(first, second)
        self.assertEqual(first, third)

    def test_without_faker_the_label_placeholder_is_used(self):
        self.assertEqual(openmed_tools._fake_value("PERSON", "John Smith", None, seed="s", key=b"k"), "[PERSON]")


if __name__ == "__main__":
    unittest.main()
