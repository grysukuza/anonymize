"""A scan cut short by a pattern timeout is refused, never returned as if complete."""

import logging
import sys
import unittest
from unittest import mock

try:
    from presidio_analyzer import pattern_recognizer
except ImportError:  # the lightweight auth CI job doesn't install presidio
    raise unittest.SkipTest("requires presidio") from None

from anonymize_data import (
    BatchProcessor,
    DetectionIncomplete,
    anonymize_medical_text,
    confirm_timeouts_are_seen,
    core,
    deidentify,
    extract_pii,
    set_pattern_timeout,
)

# Stock Presidio's own email pattern needs over a minute for this.
SLOW = "Jane Roe, MRN 4471920. " + "a." * 9_900 + "@"
QUICK = "Jane Roe, MRN 4471920."


class PatternTimeoutTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(set_pattern_timeout, pattern_recognizer.REGEX_TIMEOUT_SECONDS)
        set_pattern_timeout(0.05)

    def test_every_entry_point_refuses_a_scan_that_was_cut_short(self):
        for run in (extract_pii, deidentify, anonymize_medical_text):
            with self.subTest(run=run.__name__), self.assertRaisesRegex(DetectionIncomplete, "ran out of time"):
                run(SLOW)

    def test_a_web_address_after_a_slow_stretch_is_not_returned_half_redacted(self):
        # Before this check the call returned "...[UNIQUE_ID].k2clinic.io": the
        # address pattern had run out of time, so only the digits were caught.
        with self.assertRaises(DetectionIncomplete):
            deidentify("a." * 9_900 + "@\nPortal: jroe-4471920.k2clinic.io")

    def test_the_one_shot_pipeline_refuses_when_only_its_second_scan_was_cut_short(self):
        # It scans a note with numeric dates twice, and either scan can run out of time.
        class Scanner:
            scans = 0

            def analyze(self, text, language):
                self.scans += 1
                if self.scans == 2:
                    logging.getLogger("presidio-analyzer").warning("Pattern %s timed out", "stand_in")
                return []

        scanner = Scanner()
        with (
            mock.patch.object(core, "get_analyzer", return_value=scanner),
            self.assertRaisesRegex(DetectionIncomplete, "stand_in"),
        ):
            anonymize_medical_text("Seen 01/17/1992 by Jane Roe.")
        self.assertEqual(scanner.scans, 2)

    def test_a_batch_stops_at_the_document_that_could_not_be_scanned(self):
        batch = BatchProcessor(operation="deidentify")
        results = batch.iter_texts([QUICK, SLOW, QUICK])
        self.assertEqual(next(results), "[PERSON], [MEDICAL_RECORD_NUMBER].")
        with self.assertRaises(DetectionIncomplete):
            next(results)
        with self.assertRaises(DetectionIncomplete):
            batch.process_texts([QUICK, SLOW])

    def test_the_scan_after_a_refused_one_is_unaffected(self):
        with self.assertRaises(DetectionIncomplete):
            extract_pii(SLOW)
        self.assertEqual(deidentify(QUICK), "[PERSON], [MEDICAL_RECORD_NUMBER].")

    def test_a_silenced_presidio_logger_is_refused_because_it_would_hide_timeouts(self):
        log = logging.getLogger("presidio-analyzer")
        self.addCleanup(log.setLevel, log.level)
        log.setLevel(logging.ERROR)
        with self.assertRaisesRegex(RuntimeError, "silenced"):
            extract_pii(QUICK)

    def test_a_filter_on_the_presidio_logger_is_refused(self):
        log = logging.getLogger("presidio-analyzer")

        def drop_everything(_record):
            return False

        log.addFilter(drop_everything)
        self.addCleanup(log.removeFilter, drop_everything)
        with self.assertRaisesRegex(RuntimeError, "filtered"):
            extract_pii(SLOW)

    def test_a_logger_that_lost_the_watch_is_refused(self):
        log = logging.getLogger("presidio-analyzer")
        log.removeHandler(core._TIMEOUT_WATCH)
        self.addCleanup(log.addHandler, core._TIMEOUT_WATCH)
        with self.assertRaisesRegex(RuntimeError, "handler"):
            extract_pii(SLOW)

    def test_logging_switched_off_everywhere_is_refused(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        with self.assertRaisesRegex(RuntimeError, "silenced"):
            extract_pii(SLOW)

    def test_the_limit_is_set_wherever_presidio_keeps_one(self):
        set_pattern_timeout(7)
        holders = {
            name: module.REGEX_TIMEOUT_SECONDS
            for name, module in sys.modules.items()
            if name.startswith("presidio_analyzer") and hasattr(module, "REGEX_TIMEOUT_SECONDS")
        }
        # The IBAN recognizer keeps its own copy, apart from the pattern recognizer's.
        self.assertIn("presidio_analyzer.pattern_recognizer", holders)
        self.assertIn("presidio_analyzer.predefined_recognizers.generic.iban_recognizer", holders)
        self.assertEqual(set(holders.values()), {7})

    def test_a_forced_timeout_is_noticed_on_the_installed_presidio(self):
        set_pattern_timeout(9)
        confirm_timeouts_are_seen()
        # The limit in force before the check is back afterwards.
        self.assertEqual(pattern_recognizer.REGEX_TIMEOUT_SECONDS, 9)

    def test_the_check_fails_when_presidio_logs_the_timeout_somewhere_else(self):
        elsewhere = logging.getLogger("presidio-renamed")
        with (
            mock.patch.object(pattern_recognizer, "logger", elsewhere),
            self.assertRaisesRegex(RuntimeError, "went unnoticed"),
        ):
            confirm_timeouts_are_seen()

    def test_the_check_fails_when_presidio_words_the_warning_differently(self):
        class Reworded:
            def debug(self, *args, **kwargs):
                pass

            def warning(self, message, *args, **kwargs):
                logging.getLogger("presidio-analyzer").warning("Pattern %s was skipped", *args[:1])

        with (
            mock.patch.object(pattern_recognizer, "logger", Reworded()),
            self.assertRaisesRegex(RuntimeError, "went unnoticed"),
        ):
            confirm_timeouts_are_seen()

    def test_the_timeout_must_be_positive(self):
        for seconds in (0, -1):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                set_pattern_timeout(seconds)


if __name__ == "__main__":
    unittest.main()
