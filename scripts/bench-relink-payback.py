#!/usr/bin/env python3
"""Compare complete edit sequences, retaining adaptive history between links.

Linux diagnostic, not a production workload claim. Both cached implementations
train on real invocations; no synthetic policy costs or extra reference links
inside a measured sequence. Byte equality is checked across all roles.
"""
import argparse
import json
import os
from pathlib import Path
import random
import resource
import runpy
import shutil
import statistics
import struct
import time

helpers = runpy.run_path(str(Path(__file__).with_name("bench-relink-vs-cold.py")))
run_link = helpers["run_link"]
digest = helpers["digest"]


def edit_sequence(train, sequence):
    variants = [("training", "resize" if i % 2 == 0 else "base") for i in range(train)]
    if sequence == "broad":
        variants += [("evaluation", "resize" if i % 2 == 0 else "base") for i in range(12)]
    elif sequence == "burst":
        variants += [("evaluation", variant) for variant in ["null", "null", "local", "null"]]
    elif sequence == "unchanged":
        variants += [("evaluation", "null")] * 4
    else:
        variants += [("evaluation", variant) for variant in
                     ["resize", "null", "base", "null", "local", "null", "null", "null"]]
    return variants


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--json", type=Path, required=True)
    p.add_argument("--rounds", type=int, default=12)
    p.add_argument("--train", type=int, default=32)
    p.add_argument("--objects", type=int, default=160)
    p.add_argument("--bytes", type=int, default=16384)
    p.add_argument("--relocations", type=int, default=1)
    p.add_argument("--relocation-gap", type=int, default=0, help="Zero bytes between relocation fields")
    p.add_argument("--cpu", type=int, default=3)
    p.add_argument("--settle-ms", type=float, default=40)
    p.add_argument("--sequence", choices=["broad", "phase-shift", "burst", "unchanged"], default="broad")
    p.add_argument("--unique-inputs", action="store_true", help="Give each staged object a fixed distinct data word")
    p.add_argument("--same-size", action="store_true", help="Change object bodies without resizing")
    args = p.parse_args()
    if min(args.rounds, args.train, args.objects, args.bytes) < 1 or args.settle_ms < 0 or args.relocations < 0 or args.relocation_gap < 0:
        p.error("counts must be positive and settling nonnegative")
    os.sched_setaffinity(0, {args.cpu})
    binaries = {"candidate": args.candidate.resolve(), "baseline": args.baseline.resolve(),
                "cold": args.candidate.resolve()}
    identities = {k: dict(path=str(v), sha256=digest(v)) for k, v in binaries.items()}
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    env = {key: value for key, value in os.environ.items() if not key.startswith("BALD_")}
    env.update(DEBUGINFOD_URLS="", BALD_CACHE=str(work / "cache"))
    gap = f".fill {args.relocation_gap},1,0\n" if args.relocation_gap else ""
    for name, size, value in [("base", args.bytes, 1), ("resize", args.bytes if args.same_size else args.bytes + 16, 2),
                               ("local", args.bytes, 3)]:
        (work / f"{name}.s").write_text(
            f".data\n.rept {args.relocations}\n.quad entry\n{gap}.endr\n.fill 32,1,0\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n")
        helpers["checked"](["clang", "-c", f"{name}.s", "-o", f"{name}.o"], work)
    (work / "entry.s").write_text(".text\n.globl entry\nentry: ret\n.section .note.GNU-stack,\"\",@progbits\n")
    helpers["checked"](["clang", "-c", "entry.s", "-o", "entry.o"], work)
    inputs = [f"input-{i}.o" for i in range(args.objects)]
    (work / "inputs.rsp").write_text("\n".join(inputs))
    tail = ["--no-fork", "--threads=1", "--incremental", "--build-id=none", "--stats",
            "-e", "entry", "entry.o", "@inputs.rsp", "-o", "out"]
    hashes, rows = {}, []

    data_word = None
    if args.unique_inputs:
        data = (work / "base.o").read_bytes()
        section_table = struct.unpack_from("<Q", data, 40)[0]
        section_size, count, names_index = struct.unpack_from("<HHH", data, 58)
        names_at, names_size = struct.unpack_from("<QQ", data, section_table + section_size * names_index + 24)
        names = data[names_at:names_at + names_size]
        for index in range(count):
            at = section_table + section_size * index
            name = struct.unpack_from("<I", data, at)[0]
            if names[name:names.find(b"\0", name)] == b".data":
                data_word = struct.unpack_from("<Q", data, at + 24)[0] + args.relocations * (8 + args.relocation_gap)
                break
        if data_word is None or data[data_word:data_word + 8] != bytes(8):
            raise RuntimeError("unique input marker does not fit the staged data gap")

    def stage_file(variant, index):
        if data_word is None:
            shutil.copyfile(work / f"{variant}.o", work / inputs[index])
        else:
            data = bytearray((work / f"{variant}.o").read_bytes())
            struct.pack_into("<Q", data, data_word, index + 1)
            (work / inputs[index]).write_bytes(data)

    def stage(variant):
        for index in range(len(inputs)):
            stage_file(variant, index)
        time.sleep(args.settle_ms / 1000)

    rng = random.Random(7089)
    for pair, order in enumerate(helpers["round_orders"](list(binaries), args.rounds, rng)):
        for position, role in enumerate(order):
            for path in work.glob("cache*"):
                path.unlink()
            command = [str(binaries[role]), *tail]
            role_env = dict(env, BALD_CACHE="0") if role == "cold" else env
            stage("base")
            helpers["checked"](command, work, role_env)
            # Include the learning period in the complete-sequence totals.
            variants = edit_sequence(args.train, args.sequence)
            for index, (phase, variant) in enumerate(variants):
                if variant == "local":
                    stage_file("local", 0)
                    time.sleep(args.settle_ms / 1000)
                elif variant != "null":
                    stage(variant)
                input_hashes = [digest(work / name) for name in ["entry.o", *inputs]]
                input_age_ms = (time.time_ns() - max((work / name).stat().st_ctime_ns
                                                    for name in ["entry.o", *inputs])) / 1e6
                resources_before = helpers["host_resources"](work, {args.cpu})
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                wall, code, drained, log = run_link(command, cwd=work, environment=role_env)
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                resources_after = helpers["host_resources"](work, {args.cpu})
                if code or not drained:
                    raise RuntimeError(log)
                output_hash = digest(work / "out")
                proof = (input_hashes, output_hash)
                if index in hashes and hashes[index] != proof:
                    raise RuntimeError(f"input/output mismatch: {role} step {index}")
                hashes[index] = proof
                route = ("cold-policy" if "cache preparation deferred" in log else
                         "patch" if "patch-link" in log else "null" if "null-link" in log else "full")
                rows.append(dict(pair=pair, position=position, role=role, index=index, phase=phase,
                    variant=variant, route=route, wall_ms=wall,
                    input_age_ms=input_age_ms,
                    cpu_ms=(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime)*1000,
                    user_ms=(after.ru_utime-before.ru_utime)*1000,
                    system_ms=(after.ru_stime-before.ru_stime)*1000,
                    voluntary_switches=after.ru_nvcsw-before.ru_nvcsw,
                    involuntary_switches=after.ru_nivcsw-before.ru_nivcsw,
                    minor_faults=after.ru_minflt-before.ru_minflt,
                    major_faults=after.ru_majflt-before.ru_majflt,
                    cold_layout_bytes=(work / "cache.null.layout").stat().st_size if (work / "cache.null.layout").is_file() else 0,
                    null_proof_bytes=(work / "cache.null").stat().st_size if (work / "cache.null").is_file() else 0,
                    resources_before=resources_before, resources_after=resources_after,
                    input_sha256=input_hashes, output_sha256=output_hash, route_log=log))
            print(f"pair {pair} {role}: complete", flush=True)
    summary = []
    for phase in ["all", "training", "evaluation"]:
        for metric in ["wall_ms", "cpu_ms"]:
            totals = {(pair, role): sum(r[metric] for r in rows if r["pair"] == pair
                       and r["role"] == role and (phase == "all" or r["phase"] == phase))
                      for pair in range(args.rounds) for role in binaries}
            for reference in ["baseline", "cold"]:
                ratios = [totals[pair, "candidate"] / totals[pair, reference] for pair in range(args.rounds)]
                boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(4000))
                summary.append(dict(phase=phase, metric=metric, reference=reference,
                    ratio=statistics.median(ratios), confidence_95=[boot[100], boot[3899]],
                    candidate_median=statistics.median(totals[pair, "candidate"] for pair in range(args.rounds)),
                    reference_median=statistics.median(totals[pair, reference] for pair in range(args.rounds))))
    if any(digest(path) != identities[role]["sha256"] for role, path in binaries.items()):
        raise RuntimeError("binary changed during measurement")
    args.json.write_text(json.dumps(dict(binaries=identities, options=vars(args) | {
        "candidate": str(args.candidate), "baseline": str(args.baseline), "work": str(args.work),
        "json": str(args.json)}, protocol="ready/go exec; no fork; warmed inputs, reused output; natural history; all samples retained; raw host/cgroup counters; paired bootstrap intervals unadjusted",
        rows=rows, summary=summary), indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
