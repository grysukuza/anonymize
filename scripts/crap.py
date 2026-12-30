"""Report each function's CRAP score and fail when one is over the limit.

CRAP = complexity^2 * (1 - coverage)^3 + complexity. A function scores high
when it is both branchy and untested, which is where a change is most likely
to break something unnoticed.

Complexity comes from radon. Coverage comes from coverage.py's per-function
figures, which count the statements inside a function and not its ``def``
line (that line runs at import, so counting it would credit a function that
was never called). For the same reason a function whose body sits on its
``def`` line counts as untested: put the body on its own line to have it
measured. Lines excluded with "pragma: no cover" count as missed. Methods,
nested functions and the methods of classes defined inside functions are
scored on their own. Lambdas are not scored.

The gate fails closed with exit code 2: a source file with no coverage data
or that does not parse, a function one tool sees and the other does not, or
no functions at all is an error, never a pass.

Usage (from the directory the tests ran in):
    pytest tests/ --cov=anonymize_data --cov=presidio_service --cov-report=json:coverage.json
    python scripts/crap.py coverage.json anonymize_data presidio_service [--max 30]
"""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
from collections.abc import Iterator
import json
from pathlib import Path
import sys
import tokenize

from radon.visitors import ComplexityVisitor

EXIT_OVER_LIMIT = 1
EXIT_CANNOT_SCORE = 2


class CannotScore(Exception):
    """The inputs do not let every function be scored."""


def _own_complexity(node: ast.AST) -> int:
    visitor = ComplexityVisitor()
    visitor.visit(node)
    return visitor.functions[0].complexity


def complexities(source: str) -> list[tuple[str, int, int, bool]]:
    """Return (qualified name, line, complexity, measurable) for every function.

    Functions are found at any depth: methods, closures, and the methods of a
    class defined inside a function. ``measurable`` is False when the body
    starts on the ``def`` line, which line coverage cannot tell from the
    definition itself.
    """
    found: list[tuple[str, int, int, bool]] = []

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                measurable = child.body[0].lineno > child.lineno
                found.append((name, child.lineno, _own_complexity(child), measurable))
                walk(child, name + ".")
            elif isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + ".")
            else:
                walk(child, prefix)

    walk(ast.parse(source), "")
    return found


def _source_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(sorted(path.rglob("*.py")))
        else:
            raise CannotScore(f"{raw}: no such file or directory")
    return files


def _read_source(path: Path) -> str:
    # tokenize.open honours a byte-order mark and a PEP 263 coding line.
    with tokenize.open(path) as handle:
        return handle.read()


def _coverage_of(function: dict) -> float:
    summary = function["summary"]
    # Lines excluded with "pragma: no cover" are untested code, so they count
    # as missed. Leaving them out scored a mostly-excluded function as 100%.
    statements = summary["num_statements"] + len(function["excluded_lines"])
    return summary["covered_lines"] / statements if statements else 1.0


def _first_line(function: dict) -> int:
    lines = [*function["executed_lines"], *function["missing_lines"], *function["excluded_lines"]]
    return function.get("start_line") or min(lines, default=0)


def _pair_up(
    path: Path, found: list[tuple[str, int, int, bool]], measured: dict
) -> Iterator[tuple[str, int, int, bool, dict]]:
    """Match radon's functions to coverage.py's, by name and then by order.

    Two functions may share a name (a property and its setter, an overload, a
    redefinition). coverage.py reports the later ones as ``name@line``, so
    same-named functions are paired in line order.
    """
    by_name: dict[str, list[dict]] = defaultdict(list)
    for key, function in measured.items():
        if key:  # the empty key holds module-level code
            by_name[key.partition("@")[0]].append(function)
    radon_by_name: dict[str, list[tuple[int, int, bool]]] = defaultdict(list)
    for name, line, complexity, measurable in found:
        radon_by_name[name].append((line, complexity, measurable))

    names = set(by_name) | set(radon_by_name)
    unmatched = sorted(name for name in names if len(by_name[name]) != len(radon_by_name[name]))
    if unmatched:
        raise CannotScore(f"{path}: radon and coverage.py disagree about these functions: {unmatched}")
    for name, radon_functions in radon_by_name.items():
        in_line_order = sorted(by_name[name], key=_first_line)
        for (line, complexity, measurable), function in zip(sorted(radon_functions), in_line_order, strict=True):
            yield name, line, complexity, measurable, function


def function_scores(paths: list[str], coverage: dict) -> list[tuple[float, int, float, str]]:
    """Return (crap, complexity, coverage, name) for every function, worst first."""
    files = coverage.get("files") if isinstance(coverage, dict) else None
    if not isinstance(files, dict):
        raise CannotScore("the coverage file is not a coverage.py JSON report")
    measured = {Path(name).resolve(): data for name, data in files.items()}
    scores = []
    for path in _source_files(paths):
        try:
            found = complexities(_read_source(path))
        except SyntaxError as error:
            raise CannotScore(f"{path}: {error}") from error
        if not found:
            continue
        file_data = measured.get(path.resolve())
        if not isinstance(file_data, dict) or not isinstance(file_data.get("functions"), dict):
            raise CannotScore(
                f"{path}: no per-function coverage data. Run from the directory the tests ran in, "
                "with a coverage.py that reports functions in its JSON."
            )
        for name, line, cc, measurable, function in _pair_up(path, found, file_data["functions"]):
            try:
                # A body on the def line runs at import; it counts as untested.
                share = _coverage_of(function) if measurable else 0.0
            except (KeyError, TypeError) as error:
                raise CannotScore(f"{path}: unexpected coverage data for {name}: {error!r}") from error
            scores.append((cc**2 * (1 - share) ** 3 + cc, cc, share, f"{path}:{line} {name}"))
    if not scores:
        raise CannotScore("no functions found in " + ", ".join(paths))
    return sorted(scores, reverse=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("coverage_json")
    parser.add_argument("sources", nargs="+", help="source files or directories")
    parser.add_argument("--max", type=float, default=30.0, help="highest CRAP score allowed (default 30)")
    parser.add_argument("--top", type=int, default=10, help="rows to print besides any over the limit (default 10)")
    args = parser.parse_args(argv)

    try:
        coverage = json.loads(Path(args.coverage_json).read_text(encoding="utf-8"))
        scores = function_scores(args.sources, coverage)
    except (CannotScore, OSError, ValueError) as error:
        print(f"crap.py: cannot score: {error}", file=sys.stderr)
        return EXIT_CANNOT_SCORE

    over = [row for row in scores if row[0] > args.max]
    print(f"{'CRAP':>6}  {'CC':>3}  {'cov':>4}  function")
    for crap, complexity, share, name in scores[: max(args.top, len(over))]:
        print(f"{crap:6.1f}  {complexity:3d}  {share:4.0%}  {name}")

    if over:
        print(f"\n{len(over)} function(s) over the CRAP limit of {args.max:g}.")
        return EXIT_OVER_LIMIT
    print(f"\nAll {len(scores)} functions are at or under the CRAP limit of {args.max:g}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
