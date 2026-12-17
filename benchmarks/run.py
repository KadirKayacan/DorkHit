#!/usr/bin/env python3
"""Standalone CLI for the DorkHit offline benchmark (no network)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dorkhit.benchmark import run_benchmark  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DorkHit offline accuracy and performance benchmark")
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    result = run_benchmark(iterations=max(1, int(args.iterations)))
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        m = result["accuracy"]["matching"]
        v = result["accuracy"]["validation"]
        pm = result["performance"]["matching"]
        pv = result["performance"]["validation"]
        ps = result["performance"]["scan_pipeline"]
        print(f"DorkHit v{result['version']} offline benchmark")
        print(f"matching: accuracy={m['accuracy']:.3f} precision={m['precision']:.3f} "
              f"recall={m['recall']:.3f} f1={m['f1']:.3f} cases={m['total']}")
        print(f"validation: exact={v['exact_accuracy']:.3f} precision={v['precision']:.3f} "
              f"recall={v['recall']:.3f} f1={v['f1']:.3f} cases={v['total']}")
        print(f"performance: matching={pm['queries_per_second']:.1f} q/s ({pm['ms_per_query']:.2f} ms/query) "
              f"validation={pv['cases_per_second']:.1f}/s "
              f"pipeline={ps['queries_per_second']:.1f} q/s ({ps['results_per_second']:.1f} results/s)")
        print("gates:", "PASSED" if result["gates"]["passed"] else "FAILED")
        if args.output:
            print(f"saved: {Path(args.output).expanduser()}")
    return 0 if (not args.strict or result["gates"]["passed"]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
