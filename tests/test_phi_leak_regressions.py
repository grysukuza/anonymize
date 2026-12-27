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
    raise unittest.SkipTest("requires presidio and faker")

from anonymize_data import BatchProcessor, PiiEntity, deidentify
from anonymize_data import openmed_tools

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


if __name__ == "__main__":
    unittest.main()
