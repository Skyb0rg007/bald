#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Paired release-binary comparisons for section and COMMON-heavy layouts."""

import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

import bench_env
import bench_exec
import bench_stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("--samples", type=int, default=101)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--custom-object", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--workloads", help="Comma-separated workload names; default: all")
    args = parser.parse_args()
    if args.samples < 2 or args.threads < 1:
        parser.error("samples must be at least two and threads must be positive")
    arms = {"A": args.baseline.resolve(), "B": args.current.resolve()}
    env = bench_env.cold_link_environment()
    env["RAYON_NUM_THREADS"] = str(args.threads)
    results = []
    with tempfile.TemporaryDirectory(prefix="bald-script-bench-") as directory:
        root = Path(directory)
        custom = args.custom_object
        if custom is None:
            source = root / "sections.s"
            source.write_text(
                ".global _start\n.text\n_start:\n"
                "mov $60,%rax\nmov $23,%rdi\nsyscall\n"
                + "".join(
                    f'.section .bald_custom_{i:05d},"a",@progbits\n.quad {i}\n'
                    for i in range(12288)
                )
            )
            custom = root / "sections.o"
            subprocess.run(["as", "-o", str(custom), str(source)], check=True)
        custom = custom.resolve()
        script = root / "sections.ld"
        script.write_text(
            "SECTIONS { .many : { *(.bald_custom*) } } INSERT AFTER .text;\n"
        )
        nonallocated_script = root / "nonallocated.ld"
        nonallocated_script.write_text(
            "SECTIONS { .many (INFO) : { begin = .; *(.bald_custom*) end = .; } } INSERT AFTER .text;\n"
        )
        flags_script = root / "flags.ld"
        flags_script.write_text(
            "SECTIONS { .many : {\n"
            + "".join(
                f"INPUT_SECTION_FLAGS(!SHF_WRITE) *(.bald_custom_{i:05d})\n"
                for i in range(12288)
            )
            + "} } INSERT AFTER .text;\n"
        )
        provides_script = root / "provides.ld"
        provides_script.write_text(
            "SECTIONS { .many : {\n"
            + "".join(f"PROVIDE(unused_{i} = ABSOLUTE({i}));\n" for i in range(12288))
            + "*(.bald_custom*) } } INSERT AFTER .text;\n"
        )
        source = root / "common.s"
        source.write_text(
            ".text\n.global _start\n_start: mov $60,%eax\nmov $23,%edi\nsyscall\n"
            + "".join(f".comm common_{i},8,8\n" for i in range(20000))
        )
        common = root / "common.o"
        subprocess.run(["as", "-o", str(common), str(source)], check=True)
        common_script = root / "common.ld"
        common_script.write_text(
            "SECTIONS { .storage : { *(COMMON) } } INSERT AFTER .text;\n"
        )
        common_file_script = root / "common-file.ld"
        common_file_script.write_text(
            "SECTIONS { .storage : { *common.o(COMMON) } } INSERT AFTER .text;\n"
        )
        discard_script = root / "discard.ld"
        discard_script.write_text(
            "SECTIONS { /DISCARD/ : { *(COMMON) } .storage : { *(COMMON) } } INSERT AFTER .text;\n"
        )
        workloads = {
            "12288_sections_default": [str(custom)],
            "12288_sections_script": ["-T", str(script), str(custom)],
            "12288_sections_nonallocated_script": ["-T", str(nonallocated_script), str(custom)],
            "12288_section_flag_specs": ["-T", str(flags_script), str(custom)],
            "12288_unused_provides": ["-T", str(provides_script), str(custom)],
            "20000_commons_script": ["-T", str(common_script), str(common)],
            "20000_commons_file_script": ["-T", str(common_file_script), str(common)],
            "20000_commons_discard": ["-T", str(discard_script), str(common)],
        }
        if args.workloads:
            selected = args.workloads.split(",")
            unknown = set(selected) - workloads.keys()
            if unknown:
                parser.error(f"unknown workloads: {', '.join(sorted(unknown))}")
            workloads = {name: workloads[name] for name in selected}
        for name, link_args in workloads.items():
            samples = {"A": [], "B": []}
            output = root / "out"

            def run(arm):
                ms, code, drained, _ = bench_exec.run(
                    [str(arms[arm]), *link_args, "-o", str(output)],
                    cwd=directory,
                    environment=env,
                )
                if code != 0 or not drained:
                    raise RuntimeError(f"{name}: {arm} failed to link")
                if not bench_exec.verify_output(str(output), 23, env):
                    raise RuntimeError(f"{name}: {arm} produced a failing executable")
                output.unlink()
                return ms

            for arm in arms:
                run(arm)
            for order in bench_stats.balanced_pair_orders(args.samples, "script-perf:" + name):
                for arm in order:
                    samples[arm].append(run(arm))
            ratio, low, high = bench_stats.paired_ratio(samples["A"], samples["B"])
            result = {
                "workload": name,
                "samples_per_arm": args.samples,
                "threads": args.threads,
                "baseline_median_ms": statistics.median(samples["A"]),
                "current_median_ms": statistics.median(samples["B"]),
                "paired_ratio": ratio,
                "paired_ratio_interval": [low, high],
            }
            print(json.dumps(result), flush=True)
            results.append({**result, "samples_ms": samples})
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
