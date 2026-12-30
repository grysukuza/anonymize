"""Tests for scripts/crap.py, the CRAP gate. Needs radon and coverage."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

try:
    import coverage  # noqa: F401
    import radon  # noqa: F401
except ImportError:  # the lightweight auth CI job installs neither
    raise unittest.SkipTest("requires radon and coverage") from None

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import crap  # noqa: E402

MODULE = textwrap.dedent(
    """
    def called(x):
        return x + 1


    def never_called(a, b, c):
        if a and b:
            return 1
        if b or c:
            return 2
        for item in (a, b, c):
            if item:
                return 3
        return 4


    def outer(x):
        def inner_branchy(y):
            if y > 0 and y < 10:
                return 1
            if y > 20 or y < -20:
                return 2
            for n in range(y):
                if n % 2 and n % 3:
                    return n
            return 0

        return x


    class Thing:
        def method(self):
            return 1

        class Nested:
            def deep(self):
                return 2


    called(1)
    outer(1)
    Thing().method()
    """
)


class CrapGateTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "mod.py").write_text(MODULE, encoding="utf-8")
        environment = {**os.environ, "COVERAGE_FILE": str(self.root / ".coverage")}
        for command in (["run", "--include=pkg/*", "pkg/mod.py"], ["json", "-o", "coverage.json"]):
            subprocess.run(  # noqa: S603
                [sys.executable, "-m", "coverage", *command],
                cwd=self.root, env=environment, check=True, capture_output=True,
            )
        self._cwd = os.getcwd()
        os.chdir(self.root)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def _scores(self):
        data = json.loads(Path("coverage.json").read_text(encoding="utf-8"))
        rows = crap.function_scores(["pkg"], data)
        return {name.split(" ", 1)[1]: (score, cc, share) for score, cc, share, name in rows}

    def _run(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return crap.main(list(argv))

    def test_a_never_called_function_gets_no_credit_for_its_def_line(self):
        score, complexity, share = self._scores()["never_called"]
        self.assertEqual(share, 0.0)
        self.assertEqual(score, complexity**2 + complexity)

    def test_nested_functions_and_nested_class_methods_are_scored(self):
        scores = self._scores()
        for name in ("outer.inner_branchy", "Thing.method", "Thing.Nested.deep"):
            self.assertIn(name, scores)
        self.assertEqual(scores["outer.inner_branchy"][2], 0.0)
        self.assertEqual(scores["called"][2], 1.0)

    def test_exit_code_fails_the_build_over_the_limit_and_passes_under_it(self):
        self.assertEqual(self._run("coverage.json", "pkg"), crap.EXIT_OVER_LIMIT)
        self.assertEqual(self._run("coverage.json", "pkg", "--max", "1000"), 0)

    def test_missing_or_mismatched_inputs_are_errors_not_passes(self):
        Path("empty.json").write_text('{"files": {}}', encoding="utf-8")
        self.assertEqual(self._run("empty.json", "pkg", "--max", "1000"), crap.EXIT_CANNOT_SCORE)
        self.assertEqual(self._run("coverage.json", "no_such_dir", "--max", "1000"), crap.EXIT_CANNOT_SCORE)
        self.assertEqual(self._run("missing.json", "pkg", "--max", "1000"), crap.EXIT_CANNOT_SCORE)
        Path("empty_dir").mkdir()
        self.assertEqual(self._run("coverage.json", "empty_dir", "--max", "1000"), crap.EXIT_CANNOT_SCORE)

    def test_a_single_file_and_an_absolute_path_are_scored_the_same(self):
        data = json.loads(Path("coverage.json").read_text(encoding="utf-8"))
        by_dir = crap.function_scores(["pkg"], data)
        self.assertEqual([row[:3] for row in crap.function_scores(["pkg/mod.py"], data)], [row[:3] for row in by_dir])
        absolute = crap.function_scores([str(self.root / "pkg")], data)
        self.assertEqual([row[:3] for row in absolute], [row[:3] for row in by_dir])

    def _measure(self, source, encoding="utf-8"):
        (self.root / "pkg" / "mod.py").write_text(textwrap.dedent(source), encoding=encoding)
        environment = {**os.environ, "COVERAGE_FILE": str(self.root / ".coverage")}
        for command in (["run", "--include=pkg/*", "pkg/mod.py"], ["json", "-o", "coverage.json"]):
            subprocess.run(  # noqa: S603
                [sys.executable, "-m", "coverage", *command],
                cwd=self.root, env=environment, check=True, capture_output=True,
            )

    def test_code_excluded_from_coverage_counts_as_untested(self):
        self._measure(
            """
            def hidden(a, b):  # pragma: no cover
                if a and b:
                    return 1
                return 2


            def mostly_hidden(a, b, c):
                if a:  # pragma: no cover
                    if b and c:
                        return 1
                    if b or c:
                        return 2
                    return 3
                return 4


            mostly_hidden(0, 0, 0)
            """
        )
        scores = self._scores()
        self.assertEqual(scores["hidden"][2], 0.0)
        self.assertLess(scores["mostly_hidden"][2], 0.5)

    def test_functions_that_share_a_name_are_each_scored(self):
        self._measure(
            """
            import functools


            class Thing:
                @property
                def value(self):
                    return self._value

                @value.setter
                def value(self, new):
                    if new and new > 0 or new == -1:
                        self._value = new
                    elif new is None or new == 0:
                        self._value = 0


            @functools.singledispatch
            def show(item):
                return str(item)


            @show.register
            def _(item: int):
                return item + 1


            @show.register
            def _(item: list):
                if item and item[0] or len(item) > 3:
                    return 1
                return 0


            thing = Thing()
            thing._value = 1
            thing.value
            show(1)
            """
        )
        data = json.loads(Path("coverage.json").read_text(encoding="utf-8"))
        rows = [(name.split(" ", 1)[1], share) for _, _, share, name in crap.function_scores(["pkg"], data)]
        # show(1) dispatches to the int version, so the generic one never runs.
        expected = [("Thing.value", 0.0), ("Thing.value", 1.0), ("_", 0.0), ("_", 1.0), ("show", 0.0)]
        self.assertEqual(sorted(rows), expected)

    def test_a_body_on_the_def_line_counts_as_untested(self):
        # The line runs when the module is imported, so line coverage would
        # credit a function that was never called.
        self._measure(
            """
            def one_liner(a=0, b=0, c=0, d=0, e=0): return 1 if (a and b or c) else (2 if (d or e) else (3 if a else 4))


            def same_body_below(a=0, b=0, c=0, d=0, e=0):
                return 1 if (a and b or c) else (2 if (d or e) else (3 if a else 4))
            """
        )
        scores = self._scores()
        self.assertEqual(scores["one_liner"], scores["same_body_below"])
        self.assertEqual(scores["one_liner"][2], 0.0)
        self.assertEqual(self._run("coverage.json", "pkg"), crap.EXIT_OVER_LIMIT)

    def test_methods_of_a_class_defined_inside_a_function_are_scored(self):
        self._measure(
            """
            def factory():
                class Local:
                    def method(self, x):
                        if x and x > 1 or x == -1:
                            return 1
                        return 0

                return Local


            class Service:
                def build(self):
                    class Handler:
                        def handle(self):
                            return 1

                    return Handler


            factory()().method(2)
            Service().build()
            """
        )
        scores = self._scores()
        # method(2) runs two of its three statements; handle() is never called.
        self.assertAlmostEqual(scores["factory.Local.method"][2], 2 / 3)
        self.assertEqual(scores["Service.build.Handler.handle"][2], 0.0)
        self.assertEqual(self._run("coverage.json", "pkg", "--max", "1000"), 0)

    def test_a_source_file_with_a_byte_order_mark_is_scored(self):
        self._measure("def called(x):\n    return x + 1\n\n\ncalled(1)\n", encoding="utf-8-sig")
        self.assertEqual(self._scores()["called"][2], 1.0)

    def test_unusable_inputs_are_errors_with_no_traceback(self):
        Path("list.json").write_text("[]", encoding="utf-8")
        self.assertEqual(self._run("list.json", "pkg", "--max", "1000"), crap.EXIT_CANNOT_SCORE)
        Path("text.json").write_text("not json", encoding="utf-8")
        self.assertEqual(self._run("text.json", "pkg", "--max", "1000"), crap.EXIT_CANNOT_SCORE)
        (self.root / "pkg" / "broken.py").write_text("def broken(:\n", encoding="utf-8")
        self.assertEqual(self._run("coverage.json", "pkg", "--max", "1000"), crap.EXIT_CANNOT_SCORE)


if __name__ == "__main__":
    unittest.main()
