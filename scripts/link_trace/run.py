#!/usr/bin/env python3
"""Matched Bald/Wild completion traces and fixed plain-binary controls (Linux).

Run only after both instrumented builds have been frozen and all builds stopped.
This is a diagnostic, not a performance gate. Source events and observer events
use CLOCK_MONOTONIC. CPU/fault counters are process-wide and reset at fork.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import select
import signal
import statistics
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bench_env import controlled_environment
from bench_exec import _LAUNCHER
from bench_host import assert_no_compilers
from elf_exports import dynamic_exports
from large_cpp_validate import runtime_environment, smoke
from script_support import sha256_file


def read_events(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "r") as stream:
        lines = stream.read().splitlines()
    events = []
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 7:
            raise RuntimeError(f"invalid probe record: {line!r}")
        events.append(dict(zip(
            ("ns", "pid", "tid", "cpu_ns", "minor_faults", "major_faults", "event"),
            [*map(int, fields[:6]), fields[6]], strict=True)))
    return sorted(events, key=lambda event: event["ns"])


def execute(command, cwd, environment, log, traced, timeout=120):
    """Ready/go exec, pidfd caller boundary, subreaper wait4 for every descendant."""
    trace = os.memfd_create("link-completion-trace", 0)
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    environment = dict(environment)
    if traced:
        environment["LINK_TRACE_FD"] = str(trace)
    with log.open("wb") as stderr:
        child = subprocess.Popen(
            ["/bin/sh", "-c", _LAUNCHER, "launcher", "", str(ready_w), str(go_r), *command],
            cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=stderr, process_group=0,
            pass_fds=(ready_w, go_r, trace),
        )
        os.close(ready_w)
        os.close(go_r)
        pidfd = os.pidfd_open(child.pid)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        try:
            if os.read(ready_r, 1) != b"R":
                raise RuntimeError("launcher failed before ready")
            start = time.monotonic_ns()
            os.write(go_w, b"G\n")
            if not poller.poll(timeout * 1000):
                raise TimeoutError(f"caller timed out: {command}")
            caller_exit = time.monotonic_ns()
            pid, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            exits = [{"pid": pid, "ns": caller_exit, "status": child.returncode,
                      "cpu_ms": (usage.ru_utime + usage.ru_stime) * 1000}]
            deadline = time.monotonic() + 30
            while True:
                try:
                    pid, status, usage = os.wait4(-child.pid, os.WNOHANG)
                except ChildProcessError:
                    break
                if pid:
                    exits.append({"pid": pid, "ns": time.monotonic_ns(),
                                  "status": os.waitstatus_to_exitcode(status),
                                  "cpu_ms": (usage.ru_utime + usage.ru_stime) * 1000})
                elif time.monotonic() > deadline:
                    raise TimeoutError("descendant drain timed out")
                else:
                    time.sleep(0.0005)
            end = time.monotonic_ns()
            if any(row["status"] for row in exits):
                raise RuntimeError(f"link failure: {exits}; see {log}")
            events = read_events(trace)
            if traced and not events:
                raise RuntimeError("instrumented binary emitted no events")
            return {"start_ns": start, "caller_exit_ns": caller_exit,
                    "drained_ns": end, "caller_ms": (caller_exit - start) / 1e6,
                    "drained_ms": (end - start) / 1e6, "exits": exits,
                    "events": events}
        except BaseException as error:
            # Preserve malformed/partial records as well as normal receipts.
            # These files are diagnostic evidence, never successful samples.
            size = os.fstat(trace).st_size
            log.with_suffix(".failed.trace.tsv").write_bytes(os.pread(trace, size, 0))
            log.with_suffix(".failed.json").write_text(json.dumps({
                "command": command, "error": repr(error), "pid": child.pid,
                "trace_bytes": size,
            }, indent=2) + "\n")
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            while True:
                try:
                    os.waitpid(-child.pid, 0)
                except ChildProcessError:
                    break
            raise
        finally:
            for fd in (trace, ready_r, go_w, pidfd):
                os.close(fd)


def segments(row):
    events = row["events"]
    if not events:
        return {}
    times = {event["event"]: event["ns"] for event in events}
    required = {"process_start", "link_child_start", "writer_begin", "bytes_complete",
                "output_unmapped", "writer_end", "output_ready"}
    if row["fork"]:
        required |= {"notify_begin", "notify_end"}
    missing = required - times.keys()
    if missing:
        raise RuntimeError(f"missing trace boundaries: {missing}")
    result = {}
    def span(name, start, end):
        result[name] = (end - start) / 1e6
    span("exec_to_entry", row["start_ns"], times["process_start"])
    span("entry_to_writer", times["process_start"], times["writer_begin"])
    span("writer", times["writer_begin"], times["writer_end"])
    span("bytes_to_unmapped", times["bytes_complete"], times["output_unmapped"])
    span("writer_to_ready", times["writer_end"], times["output_ready"])
    span("entry_to_ready", times["process_start"], times["output_ready"])
    span("ready_to_caller_exit", times["output_ready"], row["caller_exit_ns"])
    span("ready_to_all_reaped_upper_bound", times["output_ready"], row["drained_ns"])
    if row["fork"]:
        span("ready_to_notify", times["output_ready"], times["notify_begin"])
        span("notify_to_caller_exit", times["notify_begin"], row["caller_exit_ns"])
    return result


def chrome_trace(rows):
    result = []
    for index, row in enumerate(rows):
        if row["round"] < 0 or not row["events"]:
            continue
        base = row["start_ns"]
        label = f'{row["cell"]}/{row["arm"]}/r{row["round"]}'
        lane = index + 1
        result.append({"ph": "M", "name": "process_name", "pid": lane, "tid": 0,
                       "args": {"name": label}})
        previous = {}
        for event in row["events"]:
            tid = event["pid"]
            result.append({"ph": "i", "s": "t", "pid": lane, "tid": tid,
                           "name": event["event"], "ts": (event["ns"] - base) / 1000,
                           "args": event})
            if tid in previous:
                before = previous[tid]
                result.append({"ph": "X", "pid": lane, "tid": tid,
                               "name": event["event"],
                               "ts": (before["ns"] - base) / 1000,
                               "dur": (event["ns"] - before["ns"]) / 1000,
                               "args": {"cpu_ms": (event["cpu_ns"] - before["cpu_ns"]) / 1e6,
                                        "minor_faults": event["minor_faults"] - before["minor_faults"]}})
            previous[tid] = event
        for name, ns in (("caller_exit_observed", row["caller_exit_ns"]),
                         ("all_descendants_reaped", row["drained_ns"])):
            result.append({"ph": "i", "s": "p", "pid": lane, "tid": 0,
                           "name": name, "ts": (ns - base) / 1000})
    return {"traceEvents": result, "displayTimeUnit": "ms"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bald-plain", "bald-trace", "wild-plain", "wild-trace", "input-root", "output-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--workloads", default="blender-release,godot-release")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    # Orphaned linker children are adopted here so no next observation can
    # overlap teardown. This changes only the observer, never host settings.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if (out / "observations.json").exists():
        raise RuntimeError("observations already exist; refusing an unchanged retry")
    bins = {name: getattr(args, name).resolve() for name in
            ("bald_plain", "bald_trace", "wild_plain", "wild_trace")}
    binary_hashes = {name: sha256_file(path) for name, path in bins.items()}
    (out / "binaries.json").write_text(json.dumps(binary_hashes, indent=2) + "\n")
    environment = controlled_environment()
    environment.pop("LINK_TRACE_FD", None)
    environment["BALD_CACHE"] = "0"
    rows, cells = [], []
    def save(complete=False):
        report = {"purpose": __doc__, "complete": complete, "rounds": args.rounds,
                  "binaries": {name: {"path": str(path), "sha256": binary_hashes[name]}
                               for name, path in bins.items()}, "cells": cells, "rows": rows}
        (out / "observations.json").write_text(json.dumps(report, indent=2) + "\n")
        (out / "trace.json").write_text(json.dumps(chrome_trace(rows)) + "\n")
    save()
    for workload in args.workloads.split(","):
        cwd = args.input_root.resolve() / workload
        runtime_env = runtime_environment(workload, cwd, out)
        for mode in ("fresh", "reuse"):
            for fork in (True, False):
                key = f"{workload}.{mode}.{'fork' if fork else 'nofork'}"
                root = out / key
                root.mkdir()
                actual_fs = subprocess.check_output(
                    ["findmnt", "-n", "-o", "FSTYPE", "-T", str(root)], text=True).strip()
                if actual_fs != "ext4":
                    raise RuntimeError(f"expected ext4, got {actual_fs}")
                commands, outputs = {}, {}
                for arm, binary in bins.items():
                    directory = root / arm
                    directory.mkdir()
                    executable = binary
                    if arm.startswith("bald"):
                        executable = directory / "ld.lld"
                        executable.symlink_to(binary)
                    outputs[arm] = directory / "output"
                    commands[arm] = [str(executable), "@rsp", "-o", str(outputs[arm]),
                                     "--fork" if fork else "--no-fork"]
                golden, inodes, exports, validation = {}, {}, {}, {}
                arms = list(bins)
                for round_index in range(-1, args.rounds):
                    order = arms if round_index < 0 else arms[round_index % 4:] + arms[:round_index % 4]
                    if round_index >= 0 and round_index % 2:
                        order = list(reversed(order))
                    for arm in order:
                        output = outputs[arm]
                        if mode == "fresh":
                            output.unlink(missing_ok=True)
                        assert_no_compilers()
                        row = execute(commands[arm], cwd, environment,
                                      root / f"{arm}.{round_index}.log", arm.endswith("trace"))
                        assert_no_compilers()
                        row.update(cell=key, arm=arm, round=round_index, fork=fork,
                                   command=commands[arm])
                        row["segments_ms"] = segments(row)
                        rows.append(row)
                        identity = [output.stat().st_dev, output.stat().st_ino]
                        if round_index < 0:
                            golden[arm] = sha256_file(output)
                            inodes[arm] = identity
                            exports[arm] = sorted(dynamic_exports(output))
                            validation[arm] = smoke(workload, output, runtime_env, out)
                        elif mode == "reuse" and identity != inodes[arm]:
                            raise RuntimeError(f"reused inode changed: {key}/{arm}")
                        if round_index == args.rounds - 1:
                            if sha256_file(output) != golden[arm]:
                                raise RuntimeError(f"unstable image: {key}/{arm}")
                            validation[arm + "_final"] = smoke(workload, output, runtime_env, out)
                        if mode == "fresh":
                            output.unlink()
                        save()
                    if round_index < 0:
                        for linker in ("bald", "wild"):
                            if golden[linker + "_plain"] != golden[linker + "_trace"]:
                                raise RuntimeError(f"probe changed output: {key}/{linker}")
                        if any(exports[arm] != exports[arms[0]] for arm in arms):
                            raise RuntimeError(f"dynamic export mismatch: {key}")
                    save()
                selected = [row for row in rows if row["cell"] == key and row["round"] >= 0]
                medians = {}
                for arm in arms:
                    values = [row for row in selected if row["arm"] == arm]
                    medians[arm] = {"caller": statistics.median(row["caller_ms"] for row in values),
                                    "all_reaped_upper_bound": statistics.median(row["drained_ms"] for row in values)}
                    if values[0]["segments_ms"]:
                        medians[arm].update({name: statistics.median(row["segments_ms"][name] for row in values)
                                             for name in values[0]["segments_ms"]})
                cells.append({"key": key, "medians_ms": medians, "hashes": golden,
                              "validation": validation, "exact_exports_equal": True,
                              "diagnostic_matches_plain_image": True, "reuse_inode_check": mode == "reuse"})
                for output in outputs.values():
                    output.unlink(missing_ok=True)
                save()
                print(key, json.dumps(medians), flush=True)
    if any(sha256_file(path) != binary_hashes[name] for name, path in bins.items()):
        raise RuntimeError("binary changed during study")
    save(complete=True)


if __name__ == "__main__":
    main()
