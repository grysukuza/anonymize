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

from anonymize_data import BatchProcessor, PiiEntity, deidentify, openmed_tools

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

    def test_a_list_of_documents_still_works(self):
        with mock.patch.object(openmed_tools, "extract_pii", side_effect=_detect):
            out = BatchProcessor(operation="deidentify", method="mask").process_texts([TEXT])
        self.assertEqual(out, ["SSN [US_SSN]."])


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
            "DATE_TIME": "<date>",
            "URL": "<url>",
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
