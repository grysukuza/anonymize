"""A scan is refused, never returned as if complete, when a pattern times out or the text is over the cap on
unbroken stretches."""

import contextlib
import logging
import random
import sys
import threading
import time
import unittest
from unittest import mock

try:
    from presidio_analyzer import pattern_recognizer
except ImportError:  # the lightweight auth CI job doesn't install presidio
    raise unittest.SkipTest("requires presidio") from None

from anonymize_data import (
    BatchProcessor,
    DetectionIncomplete,
    UnbrokenTextTooLong,
    anonymize_medical_text,
    confirm_timeouts_are_seen,
    core,
    deidentify,
    extract_pii,
    set_pattern_timeout,
)

# Stock Presidio's email and web address patterns need over half a second for
# this, ten times the limit these tests set. Its 4,001-character stretch is
# under the cap on unbroken text, so the cap does not refuse it first.
SLOW = "Jane Roe, MRN 4471920. " + "a." * 2_000 + "@"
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
        # Before this check the call returned "...[UNIQUE_ID].k2clinic.io": the
        # address pattern had run out of time, so only the digits were caught.
        with self.assertRaises(DetectionIncomplete):
            deidentify("a." * 2_000 + "@\nPortal: jroe-4471920.k2clinic.io")

    def test_the_one_shot_pipeline_refuses_when_only_its_second_scan_was_cut_short(self):
        # It scans a note with numeric dates twice, and either scan can run out of time.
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
        # A log handler that de-identifies what it logs scans inside a scan.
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
        log.removeHandler(core._TIMEOUT_WATCH)
        self.addCleanup(log.addHandler, core._TIMEOUT_WATCH)
        with self.assertRaisesRegex(RuntimeError, "handler"):
            extract_pii(SLOW)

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
            with self.assertRaisesRegex(RuntimeError, "replaced"):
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


class UnbrokenStretchTest(unittest.TestCase):
    """spaCy's time grows with the square of some stretches that have no whitespace."""

    # Without the cap each of these takes the tokenizer over half a minute.
    SLOW_STRETCHES = {
        "emoji": "\U0001f600" * 24_000,
        "commas": "," * 24_000,
        "brackets before letters": "(" * 2_000 + "a" * 50_000,
        "possessives": "x" + "'s" * 12_000,
        "currency prefixes": "US$" * 8_000,
        "colons between letters": "x:" * 48_000,
    }
    # The slowest symbols found. Stretches built from them must differ: spaCy
    # remembers a stretch it has already split.
    SLOWEST = ["\U0001f600", "\u20ac", "=", "$", "+", "%", "(", ",", "!", ";", "'", "["]

    class Scanner:
        """Stands in for the engine where only the cap is being tested."""

        def analyze(self, text, language):
            return []

    def test_text_that_would_take_the_tokenizer_a_minute_is_refused_at_once(self):
        for name, stretch in self.SLOW_STRETCHES.items():
            for run in (extract_pii, deidentify, anonymize_medical_text):
                with self.subTest(stretch=name, run=run.__name__):
                    started = time.perf_counter()
                    with self.assertRaisesRegex(UnbrokenTextTooLong, "no whitespace"):
                        run("Jane Roe, MRN 4471920. " + stretch)
                    self.assertLess(time.perf_counter() - started, 1)

    def test_text_over_the_cap_never_reaches_the_engine(self):
        scanner = mock.Mock()
        with mock.patch.object(core, "get_analyzer", return_value=scanner), self.assertRaises(UnbrokenTextTooLong):
            core.analyze("Jane Roe " + "," * 5_000)
        scanner.analyze.assert_not_called()

    def test_the_refusal_is_also_a_detection_incomplete(self):
        with self.assertRaises(DetectionIncomplete):
            extract_pii("," * 5_000)

    def test_the_refusal_names_a_length_and_none_of_the_text(self):
        with self.assertRaises(UnbrokenTextTooLong) as refused:
            extract_pii("Jane Roe 4471920 " + "," * 5_000)
        self.assertIn("5,000 characters", str(refused.exception))
        for part in ("Jane", "Roe", "4471920", ",,"):
            self.assertNotIn(part, str(refused.exception))

    def test_many_stretches_that_are_each_allowed_are_refused_together(self):
        rng = random.Random(7)  # noqa: S311
        stretches = ["".join(rng.choice(self.SLOWEST) for _ in range(1_000)) for _ in range(21)]
        with self.assertRaises(UnbrokenTextTooLong):
            extract_pii(" ".join(stretches))

    def test_the_worst_text_still_allowed_is_scanned_in_seconds(self):
        rng = random.Random(7)  # noqa: S311
        stretches = ["".join(rng.choice(self.SLOWEST) for _ in range(999)) for _ in range(20)]
        text = "Jane Roe, MRN 4471920. " + " ".join(stretches)
        self.assertLessEqual(sum(len(stretch) ** 2 for stretch in text.split()), core.MAX_UNBROKEN_WORK)
        started = time.perf_counter()
        out = deidentify(text)
        self.assertLess(time.perf_counter() - started, 30)
        self.assertTrue(out.startswith("[PERSON], [MEDICAL_RECORD_NUMBER]. "))

    def test_ordinary_long_stretches_are_still_scanned(self):
        link = "https://portal.k2clinic.io/visit?" + "&".join(f"field{n}=value{n}" for n in range(150))
        blob = "QUJD" * 1_000
        rule = "=" * 120
        ordinary = (("a 2,500-character link", link), ("4,000 characters of base64", blob), ("a table rule", rule))
        for name, stretch in ordinary:
            with self.subTest(stretch=name):
                out = deidentify(f"Jane Roe, MRN 4471920.\n{stretch}\nSeen by Dr. Alan Marsh.")
                self.assertTrue(out.startswith("[PERSON], [MEDICAL_RECORD_NUMBER]."))
                self.assertNotIn("Marsh", out)

    def test_whitespace_of_any_kind_breaks_a_stretch(self):
        with mock.patch.object(core, "get_analyzer", return_value=self.Scanner()):
            for name, space in (("space", " "), ("newline", "\n"), ("tab", "\t"), ("no-break space", "\u00a0")):
                with self.subTest(space=name):
                    self.assertEqual(core.analyze(space.join(["," * 100] * 1_000)), [])
            with self.assertRaises(UnbrokenTextTooLong):
                core.analyze("\u200b".join(["," * 100] * 1_000))  # a zero-width space is not whitespace

    def test_the_cap_is_exact(self):
        with (
            mock.patch.object(core, "get_analyzer", return_value=self.Scanner()),
            mock.patch.object(core, "MAX_UNBROKEN_WORK", 100),
        ):
            self.assertEqual(core.analyze("a" * 10), [])
            self.assertEqual(core.analyze("a" * 6 + " " + "b" * 8), [])
            with self.assertRaises(UnbrokenTextTooLong):
                core.analyze("a" * 11)
            with self.assertRaises(UnbrokenTextTooLong):
                core.analyze("a" * 6 + " " + "b" * 8 + " c")
            self.assertEqual(core.analyze(""), [])
            self.assertEqual(core.analyze(" \n "), [])


if __name__ == "__main__":
    unittest.main()
