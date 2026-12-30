"""Report each function's CRAP score and fail when one is over the limit.

CRAP = complexity^2 * (1 - coverage)^3 + complexity. A function scores high
when it is both branchy and untested, which is where a change is most likely
to break something unnoticed.

Complexity comes from radon. Coverage comes from coverage.py's per-function
figures, which count the statements inside a function and not its ``def``
line (that line runs at import, so counting it would credit a function that
was never called). Nested functions and methods are scored on their own.

The gate fails closed: a source file with no coverage data, a function one
tool sees and the other does not, or no functions at all is an error.

Usage (from the directory the tests ran in):
    pytest tests/ --cov=anonymize_data --cov=presidio_service --cov-report=json:coverage.json
    python scripts/crap.py coverage.json anonymize_data presidio_service [--max 30]
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
import json
from pathlib import Path
import sys

from radon.visitors import ComplexityVisitor

EXIT_OVER_LIMIT = 1
EXIT_CANNOT_SCORE = 2


class CannotScore(Exception):
    """The inputs do not let every function be scored."""


def _functions(block, prefix: str = "") -> Iterator[tuple[str, int]]:
    """Yield (qualified name, complexity) for a radon function and its closures."""
    name = prefix + block.name
    yield name, block.complexity
    for closure in block.closures:
        yield from _functions(closure, name + ".")


def _classes(block, prefix: str = "") -> Iterator[tuple[str, int]]:
    name = prefix + block.name
    for method in block.methods:
        yield from _functions(method, name + ".")
    for inner in block.inner_classes:
        yield from _classes(inner, name + ".")


def complexities(source: str) -> dict[str, int]:
    """Map every function, method and closure in ``source`` to its complexity."""
    visitor = ComplexityVisitor.from_code(source)
    found: dict[str, int] = {}
    for function in visitor.functions:
        found.update(_functions(function))
    for cls in visitor.classes:
        found.update(_classes(cls))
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


def _coverage_of(function: dict) -> float:
    summary = function["summary"]
    if summary["num_statements"]:
        return summary["covered_lines"] / summary["num_statements"]
    # Every statement excluded with "pragma: no cover" is untested code, not
    # covered code. A body with no statements at all has nothing to cover.
    return 0.0 if function["excluded_lines"] else 1.0


def function_scores(paths: list[str], coverage: dict) -> list[tuple[float, int, float, str]]:
    """Return (crap, complexity, coverage, name) for every function, worst first."""
    measured = {Path(name).resolve(): data for name, data in coverage.get("files", {}).items()}
    scores = []
    for path in _source_files(paths):
        complexity = complexities(path.read_text(encoding="utf-8"))
        if not complexity:
            continue
        file_data = measured.get(path.resolve())
        if file_data is None or "functions" not in file_data:
            raise CannotScore(
                f"{path}: no per-function coverage data. Run from the directory the tests ran in, "
                "with coverage.py 7.6 or newer."
            )
        covered = {name: data for name, data in file_data["functions"].items() if name}
        if set(covered) != set(complexity):
            unmatched = sorted(set(covered) ^ set(complexity))
            raise CannotScore(f"{path}: radon and coverage.py disagree about these functions: {unmatched}")
        for name, cc in complexity.items():
            share = _coverage_of(covered[name])
            scores.append((cc**2 * (1 - share) ** 3 + cc, cc, share, f"{path}:{covered[name]['start_line']} {name}"))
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
