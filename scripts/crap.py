"""Report each function's CRAP score and fail when one is over the limit.

CRAP = complexity^2 * (1 - coverage)^3 + complexity. A function scores high
when it is both branchy and untested, which is where a change is most likely
to break something unnoticed.

Usage:
    pytest tests/ --cov=anonymize_data --cov=presidio_service --cov-report=json:coverage.json
    python scripts/crap.py coverage.json [--max 30] anonymize_data presidio_service
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from radon.complexity import cc_visit


def function_scores(source_dirs: list[str], coverage: dict) -> list[tuple[float, int, float, str]]:
    """Return (crap, complexity, coverage, name) for every function and method."""
    scores = []
    for directory in source_dirs:
        for path in sorted(Path(directory).rglob("*.py")):
            file_cov = coverage["files"].get(str(path), {})
            executed = set(file_cov.get("executed_lines", []))
            missing = set(file_cov.get("missing_lines", []))
            for block in cc_visit(path.read_text()):
                if block.letter == "C":  # a class: its methods are scored on their own
                    continue
                lines = set(range(block.lineno, block.endline + 1))
                measured = len(lines & executed) + len(lines & missing)
                covered = len(lines & executed) / measured if measured else 1.0
                crap = block.complexity**2 * (1 - covered) ** 3 + block.complexity
                scores.append((crap, block.complexity, covered, f"{path}:{block.lineno} {block.fullname}"))
    return sorted(scores, reverse=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("coverage_json")
    parser.add_argument("source_dirs", nargs="+")
    parser.add_argument("--max", type=float, default=30.0, help="highest CRAP score allowed (default 30)")
    parser.add_argument("--top", type=int, default=10, help="rows to print (default 10)")
    args = parser.parse_args()

    scores = function_scores(args.source_dirs, json.loads(Path(args.coverage_json).read_text()))
    print(f"{'CRAP':>6}  {'CC':>3}  {'cov':>4}  function")
    for crap, complexity, covered, name in scores[: args.top]:
        print(f"{crap:6.1f}  {complexity:3d}  {covered:4.0%}  {name}")

    over = [row for row in scores if row[0] > args.max]
    if over:
        print(f"\n{len(over)} function(s) over the CRAP limit of {args.max:g}.")
        return 1
    print(f"\nAll {len(scores)} functions are at or under the CRAP limit of {args.max:g}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
