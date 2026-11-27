#!/usr/bin/env python3
"""Paired same-binary ELF relink vs cache-disabled full-link diagnostic.

Both arms use identical paths, inputs, arguments and an existing output. Seed
links and input edits are outside timing. This is a synthetic crossover screen,
not evidence for other formats or production workloads. Requires Linux/clang.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import runpy
import shutil
import statistics
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# Use the same prepared exec boundary as article/scorecard measurements.
run_link = runpy.run_path(str(Path(__file__).with_name("bench_exec.py")))["run"]

def checked(command, directory, env=None):
    _, code, drained, log = run_link(command, cwd=directory,
                                    environment=dict(os.environ) if env is None else env)
    if code or not drained:
        raise RuntimeError(log)
    return log


def host_resources(directory, cpus, *, proc_stat=Path("/proc/stat"),
                   cgroup_cpu=Path("/sys/fs/cgroup/cpu.stat")):
    """Raw context around launcher setup, execution and descendant draining.

    Counters can include other work on this host/cgroup. Never use them to
    rescale timings or silently remove a sample. Unsupported sources stay null.
    """
    result = dict(monotonic_ns=time.monotonic_ns(), disk=None,
                  cpu_ticks=None, cgroup_cpu_stat=None)
    try:
        usage = shutil.disk_usage(directory)
        result["disk"] = dict(total_bytes=usage.total, free_bytes=usage.free)
    except OSError:
        pass
    try:
        wanted = {f"cpu{cpu}" for cpu in cpus}
        fields = ("user", "nice", "system", "idle", "iowait", "irq",
                  "softirq", "steal", "guest", "guest_nice")
        result["cpu_ticks"] = {
            row[0]: dict(zip(fields, map(int, row[1:])))
            for line in proc_stat.read_text().splitlines()
            if (row := line.split()) and row[0] in wanted
        }
    except (OSError, ValueError):
        pass
    try:
        result["cgroup_cpu_stat"] = {
            key: int(value) for key, value in
            (line.split() for line in cgroup_cpu.read_text().splitlines())
        }
    except (OSError, ValueError):
        pass
    return result


def summarize(rows):
    result = []
    for case, binary in sorted({(row["case"], row["binary"]) for row in rows}):
        selected = [r for r in rows if r["case"] == case and r["binary"] == binary]
        references = ["cold"] + (["cold-cache"] if any(r["mode"] == "cold-cache" for r in selected) else [])
        for reference in references:
            for metric in ("wall_ms", "cpu_ms"):
                pairs = {}
                for row in selected:
                    pairs.setdefault(row["pair"], {})[row["mode"]] = row[metric]
                ratios = [p["incremental"] / p[reference] for p in pairs.values()]
                rng = random.Random(1749)
                samples = sorted(statistics.median(rng.choices(ratios, k=len(ratios)))
                                 for _ in range(4000))
                interval = [samples[100], samples[3899]]
                result.append(dict(case=case, binary=binary, reference=reference, metric=metric,
                                   incremental_median=statistics.median(p["incremental"] for p in pairs.values()),
                                   cold_median=statistics.median(p[reference] for p in pairs.values()),
                                   paired_ratio=statistics.median(ratios), confidence_95=interval,
                                   verdict=("slower" if interval[0] > 1 else
                                            "faster" if interval[1] < 1 else "inconclusive")))
    return result


def round_orders(roles, rounds, rng):
    """Williams blocks balance positions and within-round predecessor pairs."""
    count = len(roles)
    base = [0]
    for step in range(1, count):
        base.append((step + 1) // 2 if step % 2 else count - step // 2)
    orders = []
    while len(orders) < rounds:
        labels = rng.sample(roles, count)
        block = [[labels[(value + shift) % count] for value in base]
                 for shift in range(count)]
        if count % 2:
            block += [row[::-1] for row in block]
        rng.shuffle(block)
        orders.extend(block)
    return orders[:rounds]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--cold-cache", action="store_true", help="Also compare with a full link that creates reusable cache state")
    parser.add_argument("--baseline", type=Path, help="Also measure a baseline in the same paired rounds")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--work", type=Path, required=True, help="New directory; refuses existing paths")
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=32)
    parser.add_argument("--objects", type=int, default=160)
    parser.add_argument("--bytes", type=int, default=4096)
    parser.add_argument("--relocations", type=int, default=0, help="Entry-address relocations per object")
    parser.add_argument("--mixed-tail", action="store_true", help="Append a PC-relative data word to every object's relocations")
    parser.add_argument("--incremental", action="store_true", help="Enable Bald's reserved-layout patch mode")
    parser.add_argument("--settle-ms", type=float, default=0, help="Wait before seeding, outside timing, to exercise settled input identities")
    parser.add_argument("--cpu", type=int, help="Pin the runner and linkers to one allowed Linux CPU")
    parser.add_argument("--case", action="append", choices=["null", "body-one", "resize-one", "body-all", "resize-all", "mixed-edit", "timestamp-only"], help="Measure only selected cases; repeat to select more")
    parser.add_argument("--threads", type=int, default=1)
    args = parser.parse_args()
    if args.settle_ms < 0 or args.relocations < 0 or min(args.rounds, args.objects, args.bytes, args.threads) <= 0:
        parser.error("rounds, objects, bytes and threads must be positive")
    if args.cpu is not None:
        os.sched_setaffinity(0, {args.cpu})
    binary = args.bald.resolve()
    binaries = {"candidate": binary}
    if args.baseline:
        binaries["baseline"] = args.baseline.resolve()
    identities = {label: dict(path=str(path), sha256=digest(path)) for label, path in binaries.items()}
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, BALD_CACHE=str(work / "cache"), DEBUGINFOD_URLS="")
    cold_env = dict(env, BALD_CACHE="0")
    for name, size, value in [("base", args.bytes, 1), ("body", args.bytes, 2),
                              ("resize", args.bytes + 16, 3)]:
        tail = ".quad entry-.\n" if args.mixed_tail else ""
        (work / f"{name}.s").write_text(f".data\n.local payload\npayload:\n.rept {args.relocations}\n.quad entry\n.endr\n{tail}.fill {32 if args.relocations or args.mixed_tail else 0},1,0\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n")
        checked([args.clang, "-target", "x86_64-linux-gnu", "-c", f"{name}.s", "-o", f"{name}.o"], work)
    (work / "entry.s").write_text(".text\n.globl entry\nentry: ret\n.section .note.GNU-stack,\"\",@progbits\n")
    checked([args.clang, "-target", "x86_64-linux-gnu", "-c", "entry.s", "-o", "entry.o"], work)
    inputs = [f"input-{i}.o" for i in range(args.objects)]
    (work / "inputs.rsp").write_text("\n".join(inputs))
    command = [str(binary), "--no-fork", f"--threads={args.threads}", "--build-id=none",
               "-e", "entry", "entry.o", "@inputs.rsp", "-o", "out", "--stats"]
    # Both modes otherwise relink full links' outputs, as before the
    # incremental layout became the default.
    command.append("--incremental" if args.incremental else "--no-incremental")

    def clear_cache():
        for path in work.glob("cache*"):
            if path.is_dir():
                shutil.rmtree(path)
            elif path.is_file():
                path.unlink()

    def stage(case, command):
        clear_cache()
        for name in inputs:
            shutil.copyfile(work / "base.o", work / name)
        if args.settle_ms:
            time.sleep(args.settle_ms / 1000)
        checked(command, work, env)
        for i, name in enumerate(inputs):
            variant = None
            if case == "body-one" and i == 0 or case == "body-all":
                variant = "body"
            elif case == "resize-one" and i == 0 or case == "resize-all":
                variant = "resize"
            elif case == "mixed-edit":
                variant = "resize" if i == len(inputs) - 1 else "body"
            elif case == "timestamp-only":
                variant = "base"
            if variant:
                shutil.copyfile(work / f"{variant}.o", work / name)
        return hashlib.sha256(b"".join((work / p).read_bytes() for p in inputs)).hexdigest()

    rng = random.Random(1749)
    rows, probes = [], {}
    cases = args.case or ["null", "body-one", "resize-one", "body-all", "resize-all", "mixed-edit", "timestamp-only"]
    for case in cases:
        for label, executable in binaries.items():
            probe_command = [str(executable), *command[1:]]
            stage(case, probe_command)
            probes[f"{label}/{case}"] = checked(probe_command, work, env)
        modes = ["incremental", "cold"] + (["cold-cache"] if args.cold_cache else [])
        schedule = [(label, mode) for label in binaries for mode in modes]
        for pair, order in enumerate(round_orders(schedule, args.rounds, rng)):
            outputs, hashes = [], []
            for position, (label, mode) in enumerate(order):
                run_command = [str(binaries[label]), *command[1:]]
                input_hash = stage(case, run_command)
                if mode == "cold-cache":
                    clear_cache()
                age_ms = (time.time_ns() - max((work / p).stat().st_ctime_ns for p in inputs)) / 1e6
                resources_before = host_resources(work, os.sched_getaffinity(0))
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                wall, code, drained, route_log = run_link(
                    run_command, cwd=work, environment=cold_env if mode == "cold" else env)
                if code or not drained:
                    raise RuntimeError(route_log)
                route = ("patch" if "patch-link" in route_log else
                         "null" if "null-link" in route_log else "full")
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                resources_after = host_resources(work, os.sched_getaffinity(0))
                cpu = (after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime) * 1000
                output_hash = digest(work / "out")
                outputs.append(output_hash)
                hashes.append(input_hash)
                rows.append(dict(case=case, binary=label, pair=pair, position=position, input_age_ms=age_ms, mode=mode, wall_ms=wall, cpu_ms=cpu, route=route, route_log=route_log,
                                 user_ms=(after.ru_utime - before.ru_utime) * 1000,
                                 system_ms=(after.ru_stime - before.ru_stime) * 1000,
                                 voluntary_switches=after.ru_nvcsw - before.ru_nvcsw,
                                 involuntary_switches=after.ru_nivcsw - before.ru_nivcsw,
                                 resources_before=resources_before, resources_after=resources_after,
                                 minor_faults=after.ru_minflt - before.ru_minflt,
                                 major_faults=after.ru_majflt - before.ru_majflt,
                                 input_sha256=input_hash, output_sha256=output_hash))
            if len(set(outputs)) != 1 or len(set(hashes)) != 1:
                raise RuntimeError(f"{case}: incremental and cold inputs/outputs differ")
        print(case, flush=True)
    if any(digest(path) != identities[label]["sha256"] for label, path in binaries.items()):
        raise RuntimeError("A linker binary changed during measurement")
    report = dict(binaries=identities, command=command,
                  rounds=args.rounds, objects=args.objects, bytes=args.bytes, threads=args.threads, relocations=args.relocations, mixed_tail=args.mixed_tail, incremental=args.incremental, cold_cache=args.cold_cache, settle_ms=args.settle_ms, affinity=sorted(os.sched_getaffinity(0)),
                  resource_protocol="raw disk headroom, selected-CPU /proc/stat ticks and root /sys/fs/cgroup/cpu.stat bracket launcher setup and draining; may include other work; no timing normalization or sample exclusion",
                  protocol="ready/go direct exec wall; CPU includes launcher setup; stats on every timed link; warm inputs; reused output; no fork; seed outside timing; Williams order blocks; median bootstrap; intervals unadjusted across cases",
                  probes=probes, rows=rows, summary=summarize(rows))
    args.json.write_text(json.dumps(report, indent=2) + "\n")
    for row in report["summary"]:
        print(f"{row['binary']} {row['case']} {row['metric']} vs {row['reference']}: {row['paired_ratio']:.3f} {row['verdict']}")
    return 1 if any(r["binary"] == "candidate" and r["verdict"] == "slower" for r in report["summary"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
