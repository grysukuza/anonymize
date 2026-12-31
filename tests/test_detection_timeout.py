"""A scan that ran out of time, in a pattern or in splitting the text into words, is refused."""

import contextlib
import itertools
import json
import logging
import pickle
import random
import re
import sys
import threading
import time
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
    TokenizerTimedOut,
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


_UNSEEN = itertools.count()


def unseen_word():
    """A stretch the tokenizer has not split before: it answers for one it has from memory, with no search."""
    return f"Qzv{next(_UNSEEN)}x"


def shared_tokenizer():
    return core.get_analyzer().nlp_engine.nlp["en"].tokenizer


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
        for left in (others, []):  # dictConfig leaves none when it configures this logger
            with (
                self.subTest(handlers_left=len(left)),
                mock.patch.object(log, "handlers", left),
                self.assertRaisesRegex(RuntimeError, "removed"),
            ):
                extract_pii(SLOW)

    def test_the_watch_reads_a_record_before_any_other_handler(self):
        log = logging.getLogger("presidio-analyzer")
        self.assertIs(log.handlers[0], core._TIMEOUT_WATCH)

        class Rewrites(logging.Handler):
            def emit(self, record):
                record.msg, record.args = "[redacted]", ()

            def __eq__(self, other):  # equal to the watch, and still not the watch
                return True

            __hash__ = logging.Handler.__hash__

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

    def test_presidios_timeouts_outside_a_named_pattern_are_refused_without_a_made_up_name(self):
        # Presidio's two other timeout warnings; their first argument is a number of seconds.
        for message, args in (
            ("Allow list regex timed out after %s seconds (word length: %d), keeping result.", (10, 7)),
            ("IBAN format validation regex timed out after %s seconds.", (10,)),
        ):

            class Scanner:
                def analyze(self, text, language, message=message, args=args):
                    logging.getLogger("presidio-analyzer").warning(message, *args)
                    return ["found"]

            with (
                self.subTest(message=message),
                mock.patch.object(core, "get_analyzer", return_value=Scanner()),
                self.assertRaisesRegex(DetectionIncomplete, "on a check outside the named patterns") as refused,
            ):
                core.analyze(QUICK)
            self.assertNotIn("pattern 10", str(refused.exception))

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


class TokenizerSearchTest(unittest.TestCase):
    """Two of spaCy's own searches took seconds on one long stretch; their replacements match the same strings."""

    def test_the_two_rewritten_searches_match_what_spacys_own_match(self):
        import spacy

        import corpus

        stock = spacy.blank("en").tokenizer
        ours = shared_tokenizer()
        rng = random.Random(11)  # noqa: S311
        pieces = "a b Z 7 0 . . . : : @ @ / - _ ( ) , ' s $ % # ? ! … é \U0001f600 http:// www. .com x: a. .. ..."
        pieces = pieces.split() + list("[]=+&;~*")
        strings = {stretch for row in corpus.MUST_REDACT for stretch in row[1].split()}
        strings |= {"".join(rng.choice(pieces) for _ in range(rng.randint(1, 40))) for _ in range(20_000)}
        strings |= {
            f"{scheme}{user}{host}{path}"
            for scheme in ("", "http://", "https://", "mailto:")
            for user in ("", "u@", "u:p@", "u:@", ":p@", "a:b:c@", "a@b@", "u:p:q@x:y@")
            for host in ("example.com", "a.b.example.org", "localhost", "10.0.0.1", "x")
            for path in ("", "/", "/p?q=1#f", ":8080/x", "/a:b@c")
        }
        for name, (slow, quick) in core._SLOW_SEARCHES.items():
            original = getattr(stock, name).__self__
            # A spaCy release that words either pattern differently is not rewritten, and is slow again.
            self.assertEqual(original.pattern.count(slow), 1, name)
            rewritten = re.compile(original.pattern.replace(slow, quick), original.flags)
            search = original.search if name == "suffix_search" else original.match
            again = rewritten.search if name == "suffix_search" else rewritten.match
            differ = [text for text in strings if _span(search(text)) != _span(again(text))]
            self.assertEqual(differ[:3], [], name)
        differ = [text for text in strings if [t.text for t in stock(text)] != [t.text for t in ours(text)]]
        self.assertEqual(differ[:3], [])

    def test_a_spacy_pattern_worded_differently_is_reported(self):
        import spacy

        tokenizer = spacy.blank("en").tokenizer
        tokenizer.suffix_search = re.compile(r"[.,]+$").search
        with self.assertLogs("anonymize_data.core", "WARNING") as logged:
            core._bound_tokenizer(tokenizer)
        self.assertEqual(len(logged.output), 1)
        self.assertIn("suffix_search", logged.output[0])
        self.assertEqual([token.text for token in tokenizer("Roe..")], ["Roe", ".."])

    def test_a_search_that_is_not_a_compiled_pattern_is_reported_too(self):
        import functools

        import regex
        import spacy

        spacys_own = spacy.blank("en").tokenizer.url_match
        slow = core._SLOW_SEARCHES["url_match"][0]
        stand_ins = {
            "a function": lambda string: spacys_own(string),
            "a partial": functools.partial(spacys_own),
            "a pattern of another library": regex.compile(slow + r"\S+").match,
        }
        for kind, stand_in in stand_ins.items():
            with self.subTest(kind=kind):
                tokenizer = spacy.blank("en").tokenizer
                tokenizer.url_match = stand_in
                with self.assertLogs("anonymize_data.core", "WARNING") as logged:
                    core._bound_tokenizer(tokenizer)
                self.assertEqual(len(logged.output), 1)
                self.assertIn("url_match", logged.output[0])
                self.assertIs(tokenizer.url_match.step, stand_in)

    def test_a_tokenizer_that_already_has_the_replacements_is_left_alone_in_silence(self):
        import spacy

        tokenizer = spacy.blank("en").tokenizer
        core._bound_tokenizer(tokenizer)
        searches = [tokenizer.suffix_search, tokenizer.url_match]
        saved = spacy.blank("en").tokenizer.from_bytes(tokenizer.to_bytes())
        with self.assertNoLogs("anonymize_data.core", "WARNING"):
            core._bound_tokenizer(tokenizer)
            core._bound_tokenizer(saved)
        self.assertEqual([tokenizer.suffix_search, tokenizer.url_match], searches)

    def test_the_shared_engine_carries_both_replacements(self):
        tokenizer = shared_tokenizer()
        for name, (slow, quick) in core._SLOW_SEARCHES.items():
            pattern = getattr(tokenizer, name).__self__.pattern
            self.assertIn(quick, pattern, name)
            self.assertNotIn(slow, pattern, name)

    def test_a_new_word_is_checked_for_a_web_address_with_the_replacement_too(self):
        from spacy.lang import lex_attrs

        slow, quick = core._SLOW_SEARCHES["url_match"]
        pattern = lex_attrs.URL_MATCH.__self__.pattern
        self.assertEqual(pattern, shared_tokenizer().url_match.__self__.pattern)
        self.assertNotIn(slow, pattern)
        with self.assertNoLogs("anonymize_data.core", "WARNING"):
            core._quicken_like_url()
        self.assertEqual(lex_attrs.URL_MATCH.__self__.pattern, pattern)
        # One call, which no deadline can interrupt: with spaCy's own pattern it takes many times this long.
        started = time.perf_counter()
        self.assertFalse(lex_attrs.like_url("ab://" + ":" * 20_000 + "1.1"))
        self.assertLess(time.perf_counter() - started, 0.5)

    def test_a_spacy_that_checks_new_words_some_other_way_is_reported(self):
        from spacy.lang import lex_attrs

        for stand_in in (None, re.compile(r"\S+").match):
            with (
                self.subTest(stand_in=stand_in),
                mock.patch.object(lex_attrs, "URL_MATCH", stand_in),
                self.assertLogs("anonymize_data.core", "WARNING") as logged,
            ):
                core._quicken_like_url()
                self.assertIs(lex_attrs.URL_MATCH, stand_in)
            self.assertEqual(len(logged.output), 1)
            self.assertIn("like_url", logged.output[0])

    def test_an_engine_that_does_not_run_on_spacy_is_built_without_it(self):
        with mock.patch.dict(sys.modules, {"spacy.lang.lex_attrs": None}), self.assertNoLogs("anonymize_data.core"):
            core._quicken_like_url()

    def test_a_rewritten_pattern_keeps_its_flags(self):
        import spacy

        tokenizer = spacy.blank("en").tokenizer
        tokenizer.suffix_search = re.compile(r"mg$|\.\.+$|ml$", re.IGNORECASE).search
        core._bound_tokenizer(tokenizer)
        self.assertIn(r"(?<!\.)", tokenizer.suffix_search.__self__.pattern)
        self.assertTrue(tokenizer.suffix_search("5MG"))

    def test_no_single_search_is_slow_on_a_long_stretch(self):
        # With spaCy's own patterns each of these takes several times the limit below.
        tokenizer = shared_tokenizer()
        for name, stretch in (("suffix_search", "." * 19_999 + "a"), ("url_match", "x:" * 10_000)):
            with self.subTest(step=name):
                started = time.perf_counter()
                getattr(tokenizer, name)(stretch)
                self.assertLess(time.perf_counter() - started, 0.5)


class TokenizerBudgetTest(unittest.TestCase):
    """spaCy needs minutes to split some stretches that have no whitespace into words."""

    # With no limit the first five keep the tokenizer busy for many times the service's limit. The last
    # did too before the suffix search was rewritten, and still outlasts the short limit these tests set.
    SLOW_STRETCHES = {
        "emoji": "\U0001f600" * 24_000,
        "commas": "," * 24_000,
        "brackets before letters": "(" * 2_000 + "a" * 50_000,
        "possessives": "x" + "'s" * 12_000,
        "currency prefixes": "US$" * 8_000,
        "brackets, dots, a letter": "(" * 1_490 + "." * 2_981 + "a",
    }
    STEPS = ("prefix_search", "suffix_search", "infix_finditer", "token_match", "url_match")

    def short_limit(self, seconds=0.2):
        patch = mock.patch.object(core, "TOKENIZER_SECONDS", seconds)
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_limit_is_the_ten_seconds_the_readme_promises(self):
        self.assertEqual(core.TOKENIZER_SECONDS, 10)

    def test_text_that_would_take_the_tokenizer_a_minute_is_refused_at_the_limit(self):
        self.short_limit()
        for name, stretch in self.SLOW_STRETCHES.items():
            for run in (extract_pii, deidentify, anonymize_medical_text):
                with self.subTest(stretch=name, run=run.__name__):
                    started = time.perf_counter()
                    with self.assertRaisesRegex(TokenizerTimedOut, "ran out of time"):
                        run("Jane Roe, MRN 4471920. " + stretch)
                    self.assertLess(time.perf_counter() - started, 5)

    def test_the_refusal_is_a_detection_incomplete_that_quotes_none_of_the_text(self):
        self.short_limit()
        with self.assertRaises(DetectionIncomplete) as refused:
            extract_pii("Jane Roe 4471920 " + "," * 24_000)
        for part in ("Jane", "Roe", "4471920", ",,"):
            self.assertNotIn(part, str(refused.exception))

    def test_a_batch_stops_at_the_document_that_could_not_be_split(self):
        self.short_limit()
        results = BatchProcessor(operation="deidentify").iter_texts([QUICK, "," * 24_000, QUICK])
        self.assertEqual(next(results), "[PERSON], [MEDICAL_RECORD_NUMBER].")
        with self.assertRaises(TokenizerTimedOut):
            next(results)

    def test_the_scan_after_a_refused_one_is_unaffected(self):
        note = "Jane Roe, MRN 4471920, seen by Dr. Alan Marsh. " + "," * 300
        before = deidentify(note)
        self.short_limit()
        with self.assertRaises(TokenizerTimedOut):
            extract_pii("," * 24_000)
        self.assertEqual(deidentify(note), before)
        self.assertIsNone(core._TOKENIZER_BUDGET.deadline)

    def test_long_stretches_that_split_quickly_are_still_scanned(self):
        link = "https://portal.k2clinic.io/visit?" + "&".join(f"field{n}=value{n}" for n in range(300))
        bundle = [{"resource": {"id": f"obs-{n}", "code": "8480-6", "value": 120 + n}} for n in range(150)]
        quick = {
            "a 5,000-character link": link[:5_000],
            "six image links": " ".join("https://img.example.org/" + "Ab9_" * 469 for _ in range(6)),
            "a base64 image": "QUJDRGVm" * 7_500,
            "a minified JSON bundle": json.dumps({"entry": bundle}, separators=(",", ":")),
            "lines of CSV": "\n".join(",".join(f"v{row}x{col}" for col in range(40)) for row in range(60)),
            "paragraphs of Chinese": "\n".join("患者今日复诊血压控制良好继续目前治疗方案" * 100 for _ in range(6)),
            "a 5,000-digit number": "7" * 5_000,
            "table rules": "\n".join("=" * 120 for _ in range(50)),
        }
        for name, stretch in quick.items():
            with self.subTest(stretch=name):
                out = deidentify(f"Jane Roe, MRN 4471920.\n{stretch}\nSeen by Dr. Alan Marsh.")
                self.assertTrue(out.startswith("[PERSON], [MEDICAL_RECORD_NUMBER]."), out[:60])
                self.assertNotIn("Marsh", out)

    def test_a_run_of_colons_with_a_dot_in_it_is_scanned_without_delay(self):
        # No search is slow on this stretch; the check of a new word for a web address was.
        stretch = f"ab://{':' * 40_000}{next(_UNSEEN)}.1"
        started = time.perf_counter()
        out = deidentify(f"Jane Roe, MRN 4471920.\n{stretch}\nSeen by Dr. Alan Marsh.")
        self.assertLess(time.perf_counter() - started, 5)
        self.assertTrue(out.startswith("[PERSON], [MEDICAL_RECORD_NUMBER]."), out[:60])
        self.assertNotIn("Marsh", out)

    def test_every_search_the_tokenizer_makes_stops_at_the_deadline(self):
        tokenizer = shared_tokenizer()
        self.short_limit(-1)
        outer = core._TOKENIZER_BUDGET.start()
        self.addCleanup(core._TOKENIZER_BUDGET.stop, outer)
        for name in self.STEPS:
            step = getattr(tokenizer, name)
            if step is not None:
                with self.subTest(step=name), self.assertRaises(TokenizerTimedOut):
                    step("word")

    def test_the_tokenizer_has_no_deadline_outside_a_scan(self):
        self.short_limit(-1)
        with self.assertRaises(TokenizerTimedOut):
            extract_pii(unseen_word())
        word = unseen_word()
        self.assertEqual([token.text for token in shared_tokenizer()(f"{word} Roe.")], [word, "Roe", "."])

    def test_a_scan_is_refused_even_if_the_exception_that_stops_it_is_swallowed(self):
        tokenizer = shared_tokenizer()

        class Scanner:
            def analyze(self, text, language):
                with contextlib.suppress(TokenizerTimedOut):
                    tokenizer(text)
                return ["found"]

        self.short_limit(-1)
        with mock.patch.object(core, "get_analyzer", return_value=Scanner()), self.assertRaises(TokenizerTimedOut):
            core.analyze(unseen_word())

    def test_loading_the_model_does_not_count_against_the_limit(self):
        tokenizer = shared_tokenizer()

        class Scanner:
            def analyze(self, text, language):
                return [len(tokenizer(text))]

        def slow_to_load():
            time.sleep(0.3)
            return Scanner()

        self.short_limit()
        with mock.patch.object(core, "get_analyzer", slow_to_load):
            self.assertEqual(core.analyze(unseen_word()), [1])

    def test_a_scan_started_inside_another_does_not_lift_the_outer_deadline(self):
        tokenizer = shared_tokenizer()

        class Scanner:
            def analyze(self, text, language):
                if text == "inner":  # has a deadline of its own: the outer one has passed
                    return [len(tokenizer(unseen_word()))]
                with contextlib.suppress(TokenizerTimedOut):
                    tokenizer(unseen_word())
                with mock.patch.object(core, "TOKENIZER_SECONDS", 10):
                    self.inner = core.analyze("inner")
                self.after_inner = core._TOKENIZER_BUDGET.deadline
                return []

        scanner = Scanner()
        self.short_limit(-1)
        with mock.patch.object(core, "get_analyzer", return_value=scanner), self.assertRaises(TokenizerTimedOut):
            core.analyze("outer")
        self.assertEqual(scanner.inner, [1])
        self.assertLess(scanner.after_inner, time.monotonic())

    def test_a_deadline_on_one_thread_does_not_stop_a_scan_on_another(self):
        tokenizer = shared_tokenizer()
        self.short_limit(-1)
        outer = core._TOKENIZER_BUDGET.start()
        self.addCleanup(core._TOKENIZER_BUDGET.stop, outer)
        seen = []
        other = threading.Thread(target=lambda: seen.append(len(tokenizer(unseen_word()))))
        other.start()
        other.join(20)
        self.assertEqual(seen, [1])
        with self.assertRaises(TokenizerTimedOut):
            tokenizer(unseen_word())

    def test_a_search_this_package_could_not_speed_up_still_stops_at_the_deadline(self):
        import spacy

        tokenizer = spacy.blank("en").tokenizer
        tokenizer.suffix_search = re.compile(r"[.,]+$").search
        with self.assertLogs("anonymize_data.core", "WARNING"):
            core._bound_tokenizer(tokenizer)
        self.short_limit(-1)
        outer = core._TOKENIZER_BUDGET.start()
        self.addCleanup(core._TOKENIZER_BUDGET.stop, outer)
        with self.assertRaises(TokenizerTimedOut):
            tokenizer.suffix_search("word")

    def test_the_bounded_tokenizer_can_still_be_copied_and_saved(self):
        import spacy

        tokenizer = spacy.blank("en").tokenizer  # the shared one would copy the model's whole vocabulary
        core._bound_tokenizer(tokenizer)
        text = "Jane Roe's MRN is 4471920... (see http://u:p@example.org/x), US$5."
        tokens = [token.text for token in tokenizer(text)]
        copied = pickle.loads(pickle.dumps(tokenizer))  # noqa: S301 - what spaCy does to run on several processes
        saved = spacy.blank("en").tokenizer.from_bytes(tokenizer.to_bytes())
        for other in (copied, saved):
            self.assertEqual([token.text for token in other(text)], tokens)


def _span(match):
    return match and match.span()


if __name__ == "__main__":
    unittest.main()
