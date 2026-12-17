#!/usr/bin/env python3
"""Standalone runner for the DorkHit controlled local end-to-end test (no external network)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dorkhit.controlled import run_controlled_test  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DorkHit controlled local end-to-end test")
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    result = run_controlled_test(iterations=max(1, int(args.iterations)))
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        v = result["verification"]
        s = result.get("scan_pipeline") or {}
        m = s.get("metrics") or {}
        print(f"DorkHit v{result['version']} controlled local test")
        print(f"verification: precision={v['precision']:.3f} recall={v['recall']:.3f} f1={v['f1']:.3f} cases={v['total']}")
        if s:
            print(f"scan: precision={m['precision']:.3f} recall={m['recall']:.3f} f1={m['f1']:.3f} "
                  f"results={s['results']} suppressed={s['false_positives_suppressed']} reports={s['reports_generated']}")
        print("gates:", "PASSED" if result["gates"]["passed"] else "FAILED")
        if args.output:
            print(f"saved: {Path(args.output).expanduser()}")
    return 0 if (not args.strict or result["gates"]["passed"]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
