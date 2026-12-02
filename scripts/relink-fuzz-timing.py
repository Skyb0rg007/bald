#!/usr/bin/env python3
"""Summarise BALD_RELINK_FUZZ_TIMING files: cached relinks vs scratch links.

Each line is one checked fuzz step: the cached ("live") link's verdicts and
the wall and --stats times of it and of the BALD_CACHE=0 scratch link that
ran right after it on the same inputs. Steps are grouped by format and
verdict; a ratio above 1 means the relink was slower than linking from
scratch. These are single unpaired samples on small generated programs, a
screen for losing routes, not a benchmark (see clanker-docs/BENCHMARKS.md).
"""
import argparse
import json
import statistics
from collections import defaultdict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--metric", choices=["stats", "wall"], default="stats",
                        help="Bald's own --stats total (default) or driver wall time")
    parser.add_argument("--worst", type=int, default=10, help="Slowest relink steps to list")
    parser.add_argument("--min-ms", type=float, default=0.0,
                        help="Ignore steps whose scratch link took less than this")
    args = parser.parse_args()
    rows = [json.loads(line) for name in args.files for line in open(name) if line.strip()]
    live, scratch = f"live_{args.metric}_ms", f"scratch_{args.metric}_ms"
    rows = [r for r in rows if r["step"] != "initial" and r[scratch] > 0 and r[scratch] >= args.min_ms]
    groups = defaultdict(list)
    for row in rows:
        row["ratio"] = row[live] / row[scratch]
        groups[(row["format"], "+".join(row["verdicts"]))].append(row)
    print(f"{'format':32} {'verdicts':16} {'n':>5} {'live ms':>9} {'scratch':>9} {'ratio':>6} {'p90':>6} {'slower':>6}")
    for (fmt, verdicts), group in sorted(groups.items()):
        ratios = sorted(r["ratio"] for r in group)
        print(f"{fmt:32} {verdicts:16} {len(group):5} "
              f"{statistics.median(r[live] for r in group):9.2f} "
              f"{statistics.median(r[scratch] for r in group):9.2f} "
              f"{statistics.median(ratios):6.2f} {ratios[int(0.9 * (len(ratios) - 1))]:6.2f} "
              f"{sum(x > 1 for x in ratios):6}")
    relinks = [r for r in rows if any(v != "full" for v in r["verdicts"])]
    fulls = [r for r in rows if all(v == "full" for v in r["verdicts"])]
    print(f"\nall steps: median ratio {statistics.median(r['ratio'] for r in rows):.2f}; "
          f"null/patch relinks slower than scratch: {sum(r['ratio'] > 1 for r in relinks)}/{len(relinks)}; "
          f"cached full links slower than scratch: {sum(r['ratio'] > 1 for r in fulls)}/{len(fulls)}")
    print(f"\nslowest {args.worst} steps:")
    for row in sorted(rows, key=lambda r: -r["ratio"])[:args.worst]:
        print(f"  {row['ratio']:5.2f} {row[live]:8.2f} vs {row[scratch]:8.2f} ms  {row['format']} seed {row['seed']} "
              f"{row['verdicts']}  {row['step']}")


if __name__ == "__main__":
    main()
