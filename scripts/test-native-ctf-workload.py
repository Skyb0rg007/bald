#!/usr/bin/env python3
"""Compile pinned real libcurl with CTF; compare GNU graphs, measure budgets/perf.

Build the independent section metrics helper first:
  cargo build -p bald-ctf-read --example usage
Then run (the control must be the old libctf implementation with matched profile):
  python3 scripts/test-native-ctf-workload.py --work /tmp/ctf-curl \
    --bald target/ci-test/bald --control /tmp/old-bald \
    --usage-tool target/debug/examples/usage --pairs 10

The 179-TU libcurl build is a real source workload. Repeating its archive 19 times
is explicitly a synthetic capacity stress, using --allow-multiple-definition;
it is not represented as a second independent real application. Complete build
and link logs, exact usage, comparison facts and timing samples remain in --work.
"""

import argparse
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import statistics
import subprocess
import tarfile
import threading
import time
import urllib.request

VERSION = "8.14.1"
URL = f"https://deb.debian.org/debian/pool/main/c/curl/curl_{VERSION}.orig.tar.gz"
SHA256 = "6766ada7101d292b42b8b15681120acd68effa4a9660935853cf6d61f0d984d4"
CFLAGS = "-O0 -gctf -ffunction-sections -fdata-sections"
DEFAULTS = {"expanded_bytes": 256 * 1024 * 1024, "copied_strings": 128 * 1024 * 1024,
            "types": 1_000_000, "references": 8_000_000, "dictionaries": 65_536}
CONFIGURE = ["--disable-shared", "--enable-static", "--without-ssl", "--without-libpsl",
             "--without-libidn2", "--without-libssh2", "--without-librtmp", "--without-zstd",
             "--without-brotli", "--without-nghttp2", "--without-nghttp3", "--without-ngtcp2"]


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def run(command, log, *, cwd=None, env=None, timeout=180):
    """wait4 retains per-process peak RSS; stdout/stderr never fill a pipe."""
    argv = [str(arg) for arg in command]
    with Path(log).open("wb") as stream:
        start = time.perf_counter_ns()
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        timer = threading.Timer(timeout, lambda: os.killpg(process.pid, signal.SIGKILL))
        timer.daemon = True
        timer.start()
        try:
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        finally:
            timer.cancel()
        result = {"command": argv, "returncode": process.returncode,
                  "elapsed_ns": time.perf_counter_ns() - start, "peak_rss_kib": usage.ru_maxrss,
                  "user_seconds": usage.ru_utime, "system_seconds": usage.ru_stime, "log": str(log)}
    return result


def checked(command, log, **kwargs):
    result = run(command, log, **kwargs)
    assert result["returncode"] == 0, f"command failed ({result['returncode']}): {command}; see {log}"
    return result


def prepare(work, cc, jobs):
    archive = work / f"curl_{VERSION}.orig.tar.gz"
    if not archive.exists():
        with urllib.request.urlopen(URL, timeout=60) as source, archive.open("wb") as target:
            shutil.copyfileobj(source, target)
    assert digest(archive) == SHA256, "source archive SHA-256 mismatch"
    source = work / f"curl-{VERSION}"
    if not source.exists():
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter="data")
    build = work / "build"
    build.mkdir(exist_ok=True)
    if not (build / "lib/Makefile").exists():
        checked([source / "configure", *CONFIGURE, f"CC={cc}", f"CFLAGS={CFLAGS}"],
                work / "configure.log", cwd=build)
    checked(["make", "-C", "lib", f"-j{jobs}"], work / "make.log", cwd=build, timeout=600)
    library = build / "lib/.libs/libcurl.a"
    assert library.is_file()
    return library


def metrics(work, library, usage_tool, ar, objcopy):
    objects = work / "objects"
    objects.mkdir(exist_ok=True)
    checked([ar, "x", library], work / "ar-extract.log", cwd=objects)
    sections = work / "sections"
    sections.mkdir(exist_ok=True)
    members = subprocess.check_output([ar, "t", str(library)], text=True).splitlines()
    raw, object_paths = [], [objects / member for member in members]
    for index, obj in enumerate(object_paths):
        section = sections / (obj.name + ".ctf")
        section.unlink(missing_ok=True)
        checked([objcopy, "--dump-section", f".ctf={section}", obj], work / f"objcopy-{index:03}.log")
        if section.exists():
            raw.append(section)
    assert len(object_paths) >= 100 and raw, "workload must have many real translation units"
    checked([usage_tool, *raw], work / "usage.tsv")
    with (work / "usage.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    total = {key: sum(int(row[key]) for row in rows) for key in DEFAULTS}
    return {"object_count": len(object_paths), "ctf_sections": len(raw),
            "object_bytes": sum(path.stat().st_size for path in object_paths),
            "encoded_ctf_bytes": sum(path.stat().st_size for path in raw), "usage": total,
            "fractions_of_default_caps": {key: total[key] / cap for key, cap in DEFAULTS.items()},
            "default_cap_headroom_corpus_copies": min(DEFAULTS[key] / value for key, value in total.items() if value),
            "input_sha256": {path.name: digest(path) for path in object_paths}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--usage-tool", type=Path, required=True)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--ld", default="ld.bfd")
    parser.add_argument("--ar", default="ar")
    parser.add_argument("--objcopy", default="objcopy")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--pairs", type=int, default=10)
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--scaled-copies", type=int, default=19)
    parser.add_argument("--scaled-max-types", type=int, default=2_000_000)
    parser.add_argument("--cpu", type=int)
    args = parser.parse_args()
    assert args.pairs >= 2 and args.scaled_copies >= 1
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    library = prepare(work, args.cc, args.jobs)
    usage = metrics(work, library, args.usage_tool.resolve(), args.ar, args.objcopy)
    print("Real libcurl CTF usage:", json.dumps(usage["usage"]), flush=True)
    spec = importlib.util.spec_from_file_location("ctf_oracle", Path(__file__).with_name("test-native-ctf.py"))
    oracle_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(oracle_module)
    oracle = oracle_module.Oracle()
    binaries = {}
    for arm, original in (("control", args.control), ("native", args.bald)):
        directory = work / "binaries" / arm
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / "ld"
        shutil.copy2(original.resolve(), target)
        binaries[arm] = target
    environment = {**os.environ, "BALD_CACHE": "0", "RAYON_NUM_THREADS": "1"}
    base = ["-r", "--whole-archive", library, "--no-whole-archive"]
    gnu = work / "curl.gnu.o"
    checked([args.ld, *base, "-o", gnu], work / "gnu-link.log", env=environment)
    proof = work / "curl.source-proof.o"
    checked([args.ld, "--ctf-variables", *base, "-o", proof], work / "gnu-proof.log", env=environment)
    shim = oracle_module.denial_shim(work, args.cc)
    native_environment = {**environment, "LD_PRELOAD": str(shim)}
    for arm, binary in binaries.items():
        output = work / f"curl.{arm}.o"
        checked([binary, "--no-fork", "--threads=1", *base, "-o", output],
                work / f"{arm}-link.log", env=native_environment if arm == "native" else environment)
        oracle_module.compare(oracle, gnu, output, work / f"curl-{arm}-exact", source_proof=proof)
    print("PASS exact GNU type graph/root/binding comparisons for both implementations", flush=True)
    # Exercise the merged archive as a subsequent real linker input too.
    gnu_relink = work / "curl.gnu-relink.o"
    native_relink = work / "curl.native-relink.o"
    checked([args.ld, "-r", gnu, "-o", gnu_relink], work / "gnu-relink.log", env=environment)
    checked([binaries["native"], "--no-fork", "--threads=1", "-r", work / "curl.native.o", "-o", native_relink],
            work / "native-relink.log", env=native_environment)
    oracle_module.compare(oracle, gnu_relink, native_relink, work / "curl-relink-exact", source_proof=proof)
    print("PASS exact GNU comparison after relinking the real merged workload", flush=True)

    # Pin only after preparing data and semantic validation. Timing uses no
    # LD_PRELOAD in either arm; the independent semantic link above uses the guard.
    available = sorted(os.sched_getaffinity(0))
    cpu = args.cpu if args.cpu is not None else available[0]
    assert cpu in available
    os.sched_setaffinity(0, {cpu})
    timing = []
    for phase, count in (("warmup", args.warmups), ("measure", args.pairs)):
        for pair in range(count):
            order = ("control", "native") if pair % 2 == 0 else ("native", "control")
            for arm in order:
                result = checked([binaries[arm], "--no-fork", "--threads=1", *base, "-o", work / "active-output.o"],
                                 work / f"{phase}-{pair:03}-{arm}.log", env=environment)
                timing.append({"phase": phase, "pair": pair, "arm": arm, **result})
    samples = [sample for sample in timing if sample["phase"] == "measure"]
    ratios, cpu_ratios = [], []
    for pair in range(args.pairs):
        arms = {sample["arm"]: sample for sample in samples if sample["pair"] == pair}
        ratios.append(arms["native"]["elapsed_ns"] / arms["control"]["elapsed_ns"])
        cpu_time = lambda arm: arms[arm]["user_seconds"] + arms[arm]["system_seconds"]
        cpu_ratios.append(cpu_time("native") / cpu_time("control"))
    rng = random.Random(20261103)
    bootstraps = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(10000))
    summary = {"pairs": args.pairs, "paired_median_native_over_control": statistics.median(ratios),
               "paired_median_change_percent": (statistics.median(ratios) - 1) * 100,
               "paired_ratio_bootstrap_95_percent_interval": [bootstraps[249], bootstraps[9749]],
               "paired_cpu_median_native_over_control": statistics.median(cpu_ratios),
               "arm_median_ms": {arm: statistics.median(sample["elapsed_ns"] for sample in samples if sample["arm"] == arm) / 1e6 for arm in binaries},
               "arm_peak_rss_kib": {arm: max(sample["peak_rss_kib"] for sample in samples if sample["arm"] == arm) for arm in binaries}}
    stress = {}
    repeated = ["-r", "--allow-multiple-definition", "--whole-archive", *([library] * args.scaled_copies), "--no-whole-archive"]
    for arm, binary in (("gnu", args.ld), ("native", binaries["native"])):
        flags = [] if arm == "gnu" else ["--no-fork", "--threads=1"]
        result = run([binary, *flags, *repeated, "-o", work / f"curl-scaled{args.scaled_copies}.{arm}.o"],
                     work / f"scaled-{arm}.log", env=environment)
        stress[arm] = {**result, "diagnostic": Path(result["log"]).read_text()[-4096:]}
    assert stress["gnu"]["returncode"] == 0, "scaled reference must be a valid GNU link"
    if stress["native"]["returncode"] != 0:
        assert "CTF type limit exceeded" in stress["native"]["diagnostic"], "unexpected capacity failure"
        override_environment = {**environment, "BALD_CTF_MAX_TYPES": str(args.scaled_max_types)}
        override = checked([binaries["native"], "--no-fork", "--threads=1", *repeated, "-o", work / "curl-scaled.native-override.o"],
                           work / "scaled-native-override.log", env=override_environment)
        oracle_module.compare(oracle, work / f"curl-scaled{args.scaled_copies}.gnu.o", work / "curl-scaled.native-override.o",
                              work / "curl-scaled-override-exact")
        stress["native_explicit_override"] = {**override, "environment": {"BALD_CTF_MAX_TYPES": str(args.scaled_max_types)},
                                              "semantic_comparison": "PASS exact GNU graph/root/bindings"}
    report = {"source": {"url": URL, "sha256": SHA256, "version": VERSION, "configure": CONFIGURE, "cflags": CFLAGS},
              "compiler": subprocess.check_output([args.cc, "--version"], text=True).splitlines()[0],
              "platform": platform.platform(), "cpu": cpu, "binary_sha256": {arm: digest(binary) for arm, binary in binaries.items()},
              "resource_caps": DEFAULTS, "real_workload": usage, "semantic_comparison": "PASS exact joint GNU/libctf graph comparison, with independently selected-input binding proof",
              "performance": summary, "raw_timings": timing,
              "capacity_stress": {"description": "Synthetic repeated real libcurl archive, allowing duplicate definitions; not an independent real application",
                                  "copies": args.scaled_copies, "extrapolated_usage": {key: value * args.scaled_copies for key, value in usage["usage"].items()},
                                  "results": stress}, "artifacts": str(work)}
    write_json(work / "workload-report.json", report)
    print(json.dumps(summary, indent=2), flush=True)
    print("Scaled native status:", stress["native"]["returncode"], stress["native"]["diagnostic"], flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
