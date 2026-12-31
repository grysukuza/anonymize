"""A scan cut short by a pattern timeout is refused, never returned as if complete."""

import contextlib
import logging
import sys
import threading
import types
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


def log_a_timeout_and_carry_on():
    """What a stand-in for Presidio does if it swallows the exception the watch raises."""
    with contextlib.suppress(DetectionIncomplete):
        logging.getLogger("presidio-analyzer").warning("Regex pattern '%s' timed out", "stand_in")


class PatternTimeoutTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(set_pattern_timeout, pattern_recognizer.REGEX_TIMEOUT_SECONDS)
        set_pattern_timeout(0.05)

    def test_every_entry_point_refuses_a_scan_that_was_cut_short(self):
        for run in (extract_pii, deidentify, anonymize_medical_text):
            with self.subTest(run=run.__name__), self.assertRaisesRegex(DetectionIncomplete, "ran out of time"):
                run(SLOW)

    def test_a_web_address_after_a_slow_stretch_is_not_returned_half_redacted(self):
        # With the address pattern out of time, only the digits in the host name are caught.
        with self.assertRaises(DetectionIncomplete):
            deidentify("a." * 9_900 + "@\nPortal: jroe-4471920.k2clinic.io")

    def test_the_one_shot_pipeline_refuses_when_only_its_second_scan_was_cut_short(self):
        class Scanner:
            scans = 0

            def analyze(self, text, language):
                self.scans += 1
                if self.scans == 2:
                    logging.getLogger("presidio-analyzer").warning("Regex pattern '%s' timed out", "stand_in")
                return []

        scanner = Scanner()
        with (
            mock.patch.object(core, "get_analyzer", return_value=scanner),
            self.assertRaisesRegex(DetectionIncomplete, "pattern stand_in"),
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

    def test_a_scan_stops_at_the_first_pattern_that_runs_out(self):
        # Two stock patterns run out of time on this text. Running both to the
        # limit would make the refusal take twice as long.
        with self.assertRaises(DetectionIncomplete) as refused:
            extract_pii(SLOW)
        self.assertEqual(str(refused.exception).count("pattern "), 1, str(refused.exception))

    def test_a_scan_is_refused_even_if_the_exception_that_stops_it_is_swallowed(self):
        class Scanner:
            def analyze(self, text, language):
                log_a_timeout_and_carry_on()
                return []

        with (
            mock.patch.object(core, "get_analyzer", return_value=Scanner()),
            self.assertRaisesRegex(DetectionIncomplete, "pattern stand_in"),
        ):
            core.analyze("Jane Roe")

    def test_a_scan_started_inside_another_does_not_erase_the_outer_record(self):
        class Scanner:
            def analyze(self, text, language):
                if text == "outer":
                    log_a_timeout_and_carry_on()
                    self.inner = core.analyze("inner")
                return []

        scanner = Scanner()
        with (
            mock.patch.object(core, "get_analyzer", return_value=scanner),
            self.assertRaisesRegex(DetectionIncomplete, "pattern stand_in"),
        ):
            core.analyze("outer")
        self.assertEqual(scanner.inner, [])

    def test_a_timeout_on_one_thread_does_not_touch_a_scan_on_another(self):
        quick_started, slow_logged, quick_done = threading.Event(), threading.Event(), threading.Event()

        class Scanner:
            def analyze(self, text, language):
                if text == "quick":
                    quick_started.set()
                    slow_logged.wait(10)
                else:
                    log_a_timeout_and_carry_on()
                    slow_logged.set()
                    quick_done.wait(10)
                return []

        outcome = {}

        def scan(text):
            try:
                outcome[text] = core.analyze(text)
            except DetectionIncomplete as refused:
                outcome[text] = refused
            if text == "quick":
                quick_done.set()

        with mock.patch.object(core, "get_analyzer", return_value=Scanner()):
            quick = threading.Thread(target=scan, args=("quick",))
            quick.start()
            self.assertTrue(quick_started.wait(10))
            slow = threading.Thread(target=scan, args=("slow",))
            slow.start()
            quick.join(20)
            slow.join(20)
        self.assertEqual(outcome["quick"], [])
        self.assertIsInstance(outcome["slow"], DetectionIncomplete)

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
        others = [handler for handler in log.handlers if handler is not core._TIMEOUT_WATCH]
        with mock.patch.object(log, "handlers", others), self.assertRaisesRegex(RuntimeError, "removed"):
            extract_pii(SLOW)

    def test_the_watch_reads_a_record_before_any_other_handler(self):
        log = logging.getLogger("presidio-analyzer")
        self.assertIs(log.handlers[0], core._TIMEOUT_WATCH)

        class Rewrites(logging.Handler):
            def emit(self, record):
                record.msg, record.args = "[redacted]", ()

        with (
            mock.patch.object(log, "handlers", [Rewrites(), *log.handlers]),
            self.assertRaisesRegex(RuntimeError, "behind another handler"),
        ):
            extract_pii(SLOW)
        self.assertEqual(deidentify(QUICK), "[PERSON], [MEDICAL_RECORD_NUMBER].")

    def test_a_timeout_warning_outside_a_scan_raises_nothing(self):
        log = logging.getLogger("presidio-analyzer")

        def presidio_times_out_elsewhere():
            log.warning("Regex pattern '%s' timed out after %s seconds, skipping.", "stand_in", 1)

        presidio_times_out_elsewhere()  # no scan has run on this thread
        with self.assertRaises(DetectionIncomplete):
            extract_pii(SLOW)
        presidio_times_out_elsewhere()  # after a refused scan

        class Broken:
            def analyze(self, text, language):
                raise OSError("model file unreadable")

        with mock.patch.object(core, "get_analyzer", return_value=Broken()), self.assertRaises(OSError):
            core.analyze(QUICK)
        presidio_times_out_elsewhere()  # after a scan that failed for another reason

    def test_a_timeout_warning_with_named_arguments_is_still_a_timeout(self):
        class Scanner:
            def analyze(self, text, language):
                logging.getLogger("presidio-analyzer").warning("Regex pattern '%(name)s' timed out", {"name": "x"})
                return ["found"]

        with (
            mock.patch.object(core, "get_analyzer", return_value=Scanner()),
            self.assertRaisesRegex(DetectionIncomplete, "outside the named patterns"),
        ):
            core.analyze(QUICK)

    def test_a_module_that_only_shares_presidios_name_prefix_is_left_alone(self):
        lookalike = types.ModuleType("presidio_analyzer_plugin")
        lookalike.REGEX_TIMEOUT_SECONDS = 60
        with mock.patch.dict(sys.modules, {"presidio_analyzer_plugin": lookalike}):
            set_pattern_timeout(7)
            self.assertEqual(deidentify(QUICK), "[PERSON], [MEDICAL_RECORD_NUMBER].")
        self.assertEqual(lookalike.REGEX_TIMEOUT_SECONDS, 60)

    def test_a_watch_that_was_turned_down_or_filtered_is_refused(self):
        watch = core._TIMEOUT_WATCH
        watch.setLevel(logging.ERROR)
        self.addCleanup(watch.setLevel, logging.WARNING)
        with self.assertRaisesRegex(RuntimeError, "silenced"):
            extract_pii(SLOW)
        watch.setLevel(logging.WARNING)

        def drop_everything(_record):
            return False

        watch.addFilter(drop_everything)
        self.addCleanup(watch.removeFilter, drop_everything)
        with self.assertRaisesRegex(RuntimeError, "filtered"):
            extract_pii(SLOW)

    def test_a_presidio_module_that_logs_somewhere_else_is_refused(self):
        # The IBAN recognizer times out its own patterns and logs that itself.
        from presidio_analyzer.predefined_recognizers.generic import iban_recognizer

        with mock.patch.object(iban_recognizer, "logger", logging.getLogger("presidio-renamed")):
            with self.assertRaisesRegex(RuntimeError, "logs to a different logger"):
                extract_pii(QUICK)
            with self.assertRaisesRegex(RuntimeError, "went unnoticed"):
                confirm_timeouts_are_seen()
        self.assertEqual(deidentify(QUICK), "[PERSON], [MEDICAL_RECORD_NUMBER].")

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
        self.assertIn("presidio_analyzer.pattern_recognizer", holders)
        self.assertIn("presidio_analyzer.predefined_recognizers.generic.iban_recognizer", holders)
        self.assertEqual(set(holders.values()), {7})

    def test_a_forced_timeout_is_noticed_on_the_installed_presidio(self):
        set_pattern_timeout(9)
        confirm_timeouts_are_seen()
        self.assertEqual(pattern_recognizer.REGEX_TIMEOUT_SECONDS, 9)

    def test_the_check_fails_when_presidio_logs_the_timeout_somewhere_else(self):
        elsewhere = logging.getLogger("presidio-renamed")
        with (
            mock.patch.object(pattern_recognizer, "logger", elsewhere),
            self.assertRaisesRegex(RuntimeError, "went unnoticed"),
        ):
            confirm_timeouts_are_seen()

    def test_the_check_fails_when_presidio_words_the_warning_differently(self):
        log = logging.getLogger("presidio-analyzer")
        as_before = log.warning

        def reworded(message, *args, **kwargs):
            as_before("Pattern %s was skipped", *args[:1])

        with mock.patch.object(log, "warning", reworded), self.assertRaisesRegex(RuntimeError, "went unnoticed"):
            confirm_timeouts_are_seen()

    def test_other_warnings_from_presidio_do_not_refuse_a_scan(self):
        class Scanner:
            def analyze(self, text, language):
                logging.getLogger("presidio-analyzer").warning("Entity %s has no recognizer in language %s", "X", "en")
                return ["found"]

        with mock.patch.object(core, "get_analyzer", return_value=Scanner()):
            self.assertEqual(core.analyze(QUICK), ["found"])

    def test_the_check_puts_the_limit_back_when_the_scan_itself_fails(self):
        class Broken:
            def analyze(self, **_):
                raise OSError("model file unreadable")

        set_pattern_timeout(9)
        with mock.patch.object(core, "get_analyzer", return_value=Broken()), self.assertRaises(OSError):
            confirm_timeouts_are_seen()
        self.assertEqual(pattern_recognizer.REGEX_TIMEOUT_SECONDS, 9)
        self.assertEqual(deidentify(QUICK), "[PERSON], [MEDICAL_RECORD_NUMBER].")

    def test_setting_a_limit_fails_when_no_presidio_module_keeps_one(self):
        # A Presidio release that moved the constant would otherwise keep its own limit, unannounced.
        with mock.patch.object(core, "_timeout_holders", return_value=[]), self.assertRaisesRegex(
            RuntimeError, "none was set"
        ):
            set_pattern_timeout(5)

    def test_the_timeout_must_be_positive(self):
        for seconds in (0, -1):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                set_pattern_timeout(seconds)


if __name__ == "__main__":
    unittest.main()
