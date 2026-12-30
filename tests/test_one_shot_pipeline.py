"""The one-shot pipeline must find the same identifiers whatever the process key.

It used to move the dates first and scan afterwards. spaCy's reading of a name
can turn on the digits of a date beside it, so the same note could come back
clean under one key and with a name in it under another.
"""

import re
import unittest
from unittest import mock

try:
    from presidio_analyzer import RecognizerResult
except ImportError:  # the lightweight auth CI job doesn't install presidio
    raise unittest.SkipTest("requires presidio") from None

from anonymize_data import anonymize_medical_text, core

# Second review of the detection change: the second row's name was missed at
# 17 of the 60 possible date offsets.
TABLE = (
    "| Dr Aleksandr Delacroix PhD | Sep 20, 1932 | 77558233 | +44 20 7946 0218 | Fall risk: Morse score 45. |\n"
    "| Siobhán D'Angelo | 01/17/1992 | 35728631 | 555-0152 | Lisinopril 20 mg PO daily. |"
)
NUMERIC_DATE = re.compile(r"\d{1,2}/\d{1,2}/\d{2,4}")


class _Scanner:
    """Stands in for the analyzer: flags whatever ``find`` returns for the text it is given."""

    def __init__(self, find):
        self.find = find
        self.seen = []

    def analyze(self, text, language):
        self.seen.append(text)
        return [RecognizerResult(label, start, end, 0.9) for label, start, end in self.find(text)]


def _flag(*needles):
    """Flag each needle wherever it occurs, as a PERSON."""

    def find(text):
        return [("PERSON", text.index(n), text.index(n) + len(n)) for n in needles if n in text]

    return find


class KeyIndependenceTest(unittest.TestCase):
    def test_the_same_identifiers_go_under_every_key(self):
        outputs = set()
        for n in range(20):
            with mock.patch.object(core, "pseudonym_key", return_value=f"process-key-{n}".encode()):
                out = anonymize_medical_text(TABLE)
            for identifier in ("Siobhán", "D'Angelo", "Delacroix", "01/17/1992", "35728631", "555-0152"):
                self.assertNotIn(identifier, out, f"key {n}")
            outputs.add(out)
        # No numeric date survives here, so nothing in the result depends on the key.
        self.assertEqual(len(outputs), 1)

    def test_what_is_scanned_does_not_depend_on_the_key(self):
        text = "Seen 03/02/2024 by Dr. Samuel Okafor. Next visit 4/9/2024."
        scanned = []
        for n in range(4):
            scanner = _Scanner(_flag("Samuel Okafor"))
            with (
                mock.patch.object(core, "get_analyzer", return_value=scanner),
                mock.patch.object(core, "pseudonym_key", return_value=f"process-key-{n}".encode()),
            ):
                anonymize_medical_text(text)
            scanned.append(scanner.seen)
        self.assertEqual(scanned[0][0], text)
        self.assertEqual(len(scanned[0]), 2)
        self.assertTrue(all(seen == scanned[0] for seen in scanned))


class MovedCopyTest(unittest.TestCase):
    def test_the_copy_is_the_text_the_first_version_scanned(self):
        # random.Random(sha256("default")).randint(-30, 30); the first version's formula.
        self.assertEqual(core._first_version_shift_days(core._DateShiftConfig(seed="default")), -11)
        scanner = _Scanner(lambda text: [])
        with mock.patch.object(core, "get_analyzer", return_value=scanner):
            core._scan_with_dates_moved("Seen 3/2/2024 and 2024-03-12; 99/99/2024 is no date.", -11)
        self.assertEqual(scanner.seen, ["Seen 02/20/2024 and 2024-03-01; 99/99/2024 is no date."])

    def test_spans_come_back_in_the_notes_own_positions(self):
        # "3/2/2024" grows by two characters when moved, so everything after it shifts.
        text = "Seen 3/2/2024 by Samuel Okafor, born 1/5/1960, and Priya Raman."
        scanner = _Scanner(_flag("Samuel Okafor", "Priya Raman", "Seen"))
        with mock.patch.object(core, "get_analyzer", return_value=scanner):
            spans = core._scan_with_dates_moved(text, 9)
        self.assertEqual(scanner.seen, ["Seen 03/11/2024 by Samuel Okafor, born 01/14/1960, and Priya Raman."])
        self.assertEqual(sorted(text[s.start : s.end] for s in spans), ["Priya Raman", "Samuel Okafor", "Seen"])

    def test_a_span_that_cuts_into_a_moved_date_is_widened_to_the_whole_date(self):
        text = "Seen 3/2/2024 by Samuel Okafor on 12/30/2023."
        copy = "Seen 03/11/2024 by Samuel Okafor on 01/08/2024."

        def find(scanned):
            self.assertEqual(scanned, copy)
            return [
                ("DATE_TIME", copy.index("11/2024"), copy.index("11/2024") + 7),  # starts inside the first date
                ("PERSON", copy.index("2024 by"), copy.index("Okafor") + 6),  # starts inside it, ends outside
                ("DATE_TIME", copy.index("on 01"), copy.index("on 01") + 5),  # ends inside the second date
                ("DATE_TIME", copy.index("01/08/2024"), len(copy) - 1),  # exactly the second date
            ]

        with mock.patch.object(core, "get_analyzer", return_value=_Scanner(find)):
            spans = core._scan_with_dates_moved(text, 9)
        self.assertEqual(
            [text[s.start : s.end] for s in spans],
            ["3/2/2024", "3/2/2024 by Samuel Okafor", "on 12/30/2023", "12/30/2023"],
        )

    def test_a_span_that_stops_where_a_moved_date_starts_does_not_take_the_date(self):
        text = "Born 1/5/1960. Okafor 3/2/2024 clinic 4/9/2024"
        copy = "Born 01/14/1960. Okafor 03/11/2024 clinic 04/18/2024"

        def find(scanned):
            self.assertEqual(scanned, copy)
            return [
                ("PERSON", copy.index("Okafor"), copy.index("03/11/2024")),  # ends on the date's first character
                ("PERSON", copy.index(" clinic"), copy.index("04/18/2024")),  # starts on a date's last boundary
                ("DATE_TIME", copy.index("04/18/2024"), len(copy)),  # ends with the text
            ]

        with mock.patch.object(core, "get_analyzer", return_value=_Scanner(find)):
            spans = core._scan_with_dates_moved(text, 9)
        self.assertEqual([text[s.start : s.end] for s in spans], ["Okafor ", " clinic ", "4/9/2024"])

    def test_a_note_without_numeric_dates_is_scanned_once(self):
        scanner = _Scanner(_flag("Samuel Okafor"))
        with mock.patch.object(core, "get_analyzer", return_value=scanner):
            out = anonymize_medical_text("Seen by Samuel Okafor on March 2nd.")
        self.assertEqual(scanner.seen, ["Seen by Samuel Okafor on March 2nd."])
        self.assertEqual(out, "Seen by Patient on March 2nd.")


class DatesTest(unittest.TestCase):
    def test_a_date_only_partly_flagged_goes_whole(self):
        text = "Seen 03/02/2024 today."

        def find(scanned):
            # The year alone, and only in the note as written: the scan of the
            # moved copy widens its own spans, so it must not be what saves this.
            return [("DATE_TIME", 11, 15)] if scanned == text else []

        with mock.patch.object(core, "get_analyzer", return_value=_Scanner(find)):
            out = anonymize_medical_text(text)
        self.assertEqual(out, "Seen [DATE_SHIFTED] today.")

    def test_a_date_beside_a_flagged_word_is_not_swallowed_by_it(self):
        text = "Seen 03/02/2024 today."
        with (
            mock.patch.object(core, "get_analyzer", return_value=_Scanner(_flag("Seen"))),
            mock.patch.object(core, "pseudonym_key", return_value=b"key-a"),
        ):
            out = anonymize_medical_text(text)
            days = core._shift_days(core._DateShiftConfig(seed="default"))
        # Nothing touched the date, so it is moved, not labelled.
        self.assertEqual(out, f"Patient {core._moved('03/02/2024', days)} today.")

    def test_a_date_nothing_flags_is_still_moved_and_by_the_keyed_offset(self):
        text = "Seen 03/02/2024 today."
        with (
            mock.patch.object(core, "get_analyzer", return_value=_Scanner(lambda text: [])),
            mock.patch.object(core, "pseudonym_key", return_value=b"key-a"),
        ):
            out = anonymize_medical_text(text)
            days = core._shift_days(core._DateShiftConfig(seed="default"))
        self.assertNotEqual(days, 0)
        self.assertNotEqual(out, text)
        self.assertEqual(out, f"Seen {core._moved('03/02/2024', days)} today.")
        self.assertEqual(len(NUMERIC_DATE.findall(out)), 1)

    def test_something_found_only_in_the_moved_copy_is_removed(self):
        text = "Jane Roe was seen 01/17/1992."

        def find(scanned):
            # As spaCy can: the name is read as a name only beside the moved date.
            return [] if scanned == text else [("PERSON", 0, 8)]

        with mock.patch.object(core, "get_analyzer", return_value=_Scanner(find)):
            out = anonymize_medical_text(text)
        self.assertNotIn("Jane Roe", out)

    def test_something_found_only_in_the_note_as_written_is_removed(self):
        text = "Jane Roe was seen 01/17/1992."

        def find(scanned):
            return [("PERSON", 0, 8)] if scanned == text else []

        with mock.patch.object(core, "get_analyzer", return_value=_Scanner(find)):
            out = anonymize_medical_text(text)
        self.assertNotIn("Jane Roe", out)


if __name__ == "__main__":
    unittest.main()
