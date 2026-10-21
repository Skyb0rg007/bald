#!/usr/bin/env python3
"""Render a completed diagnostic as text and a standalone SVG timeline page."""
import argparse
import html
import json
from pathlib import Path


def render(data):
    if not data["complete"]:
        raise ValueError("refusing to summarize an incomplete study")
    text = ["Matched Bald/Wild completion-path diagnosis",
            f"Unscored, {data['rounds']} fixed observations per case; no performance qualification.",
            "All times below are medians in milliseconds. Descendant reaping is an upper bound.",
            "Source probes use process-wide CPU/fault counters; counters reset across fork.",
            "Broad wall boundaries are comparable; internal linker phase boundaries differ.", "",
            "cell | arm | plain caller | traced caller | before writer | writer | writer to ready | ready to caller | ready to all reaped"]
    for cell in data["cells"]:
        medians = cell["medians_ms"]
        for linker in ("bald", "wild"):
            plain, traced = medians[linker + "_plain"], medians[linker + "_trace"]
            values = [plain["caller"], traced["caller"], traced["entry_to_writer"],
                      traced["writer"], traced["writer_to_ready"], traced["ready_to_caller_exit"],
                      traced["ready_to_all_reaped_upper_bound"]]
            text.append(f'{cell["key"]} | {linker} | ' + " | ".join(f"{value:.3f}" for value in values))
    text += ["", "Validation: all images stable, diagnostic/plain images identical per linker,",
             "exact cross-arm dynamic exports, native startup, reused inode checks, and",
             "successful descendant reaping. Frozen binaries unchanged at study completion.",
             "Probe controls reveal perturbation; trace timings must not replace plain benchmark results."]
    body = ['<!doctype html><meta charset="utf-8"><title>Matched linker completion traces</title>',
            '<style>body{font:14px system-ui;margin:24px;background:#fafafa;color:#222}pre{overflow:auto}',
            'svg{display:block;background:white;margin:8px 0}h2{font-size:16px}text{font:11px system-ui}</style>',
            '<h1>Matched linker completion traces</h1>',
            '<p>Source timestamps share CLOCK_MONOTONIC with the observer. Hover over intervals for CPU and faults.',
            'Interval labels name their ending event; they are not inferred call stacks.',
            'Black line: caller exit observed. Grey line: all descendants reaped (upper bound).</p>',
            '<pre>' + html.escape("\n".join(text)) + '</pre>']
    colors = ("#99c7e8", "#a9dcbd", "#ffd18e", "#d4b9ed", "#efaaaa")
    for cell in data["cells"]:
        rows = [row for row in data["rows"] if row["cell"] == cell["key"]
                and row["round"] >= 0 and row["events"]]
        limit = max(row["drained_ms"] for row in rows) * 1.04
        width, offset = 1050, 185
        body.append('<h2>' + html.escape(cell["key"]) + '</h2>')
        body.append(f'<svg viewBox="0 0 1260 {len(rows) * 52 + 30}" role="img" aria-label="{html.escape(cell["key"])}">')
        for tick in range(0, int(limit) + 1, 25):
            x = offset + tick / limit * width
            body.append(f'<path d="M{x:.2f},20 v{len(rows)*52}" stroke="#eee"/><text x="{x:.2f}" y="12">{tick} ms</text>')
        for index, row in enumerate(rows):
            y = index * 52 + 28
            body.append(f'<text x="4" y="{y+15}">{html.escape(row["arm"])} r{row["round"]}</text>')
            # Parent startup and child work are distinct resource-counter
            # domains. Never subtract one process's CPU from another's.
            previous = {}
            for event_index, event in enumerate(row["events"]):
                pid = event["pid"]
                before = previous.get(pid)
                previous[pid] = event
                if before is None:
                    continue
                begin = (before["ns"] - row["start_ns"]) / 1e6
                duration = (event["ns"] - before["ns"]) / 1e6
                cpu = (event["cpu_ns"] - before["cpu_ns"]) / 1e6
                faults = event["minor_faults"] - before["minor_faults"]
                title = f'{before["event"]} → {event["event"]}: {duration:.3f} ms wall, {cpu:.3f} ms process CPU, {faults} minor faults; pid {pid}'
                x = offset + begin / limit * width
                size = max(.5, duration / limit * width)
                body.append(f'<rect x="{x:.2f}" y="{y}" width="{size:.2f}" height="23" fill="{colors[event_index % len(colors)]}"><title>{html.escape(title)}</title></rect>')
                if size > 65:
                    body.append(f'<text x="{x+2:.2f}" y="{y+15}">{html.escape(event["event"])}</text>')
            for value, color in ((row["caller_ms"], "black"), (row["drained_ms"], "#888")):
                x = offset + value / limit * width
                body.append(f'<path d="M{x:.2f},{y-3} v31" stroke="{color}" stroke-width="2"/>')
        body.append('</svg>')
    return "\n".join(text) + "\n", "\n".join(body) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    args = parser.parse_args()
    text, page = render(json.loads((args.study / "observations.json").read_text()))
    (args.study / "report.txt").write_text(text)
    (args.study / "timeline.html").write_text(page)
    print(text)


if __name__ == "__main__":
    main()
