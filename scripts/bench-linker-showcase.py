#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build and measure deliberately linker-heavy, non-LTO programs.

Unlike the canonical scorecard, this is a size-scalable showcase corpus.  Its
sources are generated reproducibly, compilation is completed before timing,
and the measured commands invoke each linker directly.  Every linked output
is executed (or loaded for the DSO) before its sample is accepted.

The default sizes are intentionally large enough that linking, rather than a
compiler driver's setup or LTO backend, is visible on a many-core workstation.
Generated sources and objects live outside the repository under
``/home/user/reference/bench/linker-showcase-v1`` by default.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import importlib.util
import json
import os
import platform
import shlex
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = Path("/home/user/reference/bench/linker-showcase-v1")
DEFAULT_RESULT = Path("/tmp/bald-linker-showcase.json")
GENERATOR_VERSION = 2
CPP_UNITS = 4096
CPP_ROUTINES = 24
DSO_UNITS = 8192
DSO_EXPORTS = 4
ARCHIVE_MEMBERS = 16384
MEGA_DSO_UNITS = 32768
MEGA_DSO_EXPORTS = 16
VENDOR_SDK_MEMBERS = 65536
VENDOR_SDK_SELECTION_STRIDE = 100
API_CONSUMER_IMPORTS = MEGA_DSO_UNITS


def load_scorecard():
    path = ROOT / "scripts" / "bench-scorecard.py"
    spec = importlib.util.spec_from_file_location("bald_bench_scorecard", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load benchmark support from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def write_if_changed(path: Path, contents: str) -> None:
    encoded = contents.encode()
    if path.is_file() and path.read_bytes() == encoded:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encoded)


def compile_one(command: tuple[str, ...]) -> None:
    completed = subprocess.run(command, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True)
    if completed.returncode:
        raise RuntimeError(
            f"compiler failed: {shlex.join(command)}\n{completed.stderr[-4000:]}")


def compile_many(commands: list[tuple[str, ...]], jobs: int, label: str) -> None:
    if not commands:
        return
    print(f"==> {label}: compiling {len(commands)} translation units with {jobs} jobs",
          flush=True)
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(compile_one, command) for command in commands]
        for future in concurrent.futures.as_completed(futures):
            future.result()
            done += 1
            if done % 512 == 0 or done == len(commands):
                print(f"    {done}/{len(commands)}", flush=True)


def build_archive(archive: Path, response: Path) -> None:
    """Append known-unique members, then build the index, publishing atomically."""
    temporary = archive.with_name(archive.name + ".building")
    temporary.unlink(missing_ok=True)
    subprocess.run(["ar", "qc", str(temporary), f"@{response}"], check=True)
    subprocess.run(["ranlib", str(temporary)], check=True)
    os.replace(temporary, archive)


def cpp_source(index: int, units: int, routines: int) -> str:
    nxt = (index + 1) % units
    lines = [
        "template <unsigned N> __attribute__((noinline)) unsigned long mix(unsigned long x) {",
        "  unsigned long values[8];",
        "  for (unsigned i = 0; i != 8; ++i) { values[i] = x + i + N; x ^= values[i] * 33; }",
        "  return x;",
        "}",
        "namespace generated_linker_showcase {",
        f"namespace unit_{nxt:05d} {{",
    ]
    lines += [
        f"unsigned long extended_computation_routine_{routine:02d}(unsigned long, unsigned);"
        for routine in range(routines)
    ]
    lines += [
        "}",
        f"namespace unit_{index:05d} {{",
        (f'static const char description[] = "generated service module {index:05d}: '
         'shared configuration, routing, diagnostics, and registry metadata";'),
    ]
    for routine in range(routines):
        target = (routine + 1) % routines
        lines += [
            f"unsigned long extended_computation_routine_{routine:02d}(unsigned long x, unsigned depth) {{",
            f"  x = mix<{routine % 12}>(x + {index + routine + 1}UL);",
            f"  x ^= (unsigned long)description[(x + {routine}) % (sizeof(description) - 1)];",
            (f"  if (depth) x += unit_{nxt:05d}::extended_computation_routine_{target:02d}"
             "(x >> 1, depth - 1);"),
            "  return x;",
            "}",
        ]
    lines += ["}}"]
    return "\n".join(lines) + "\n"


def prepare_cpp(base: Path, jobs: int) -> list[dict]:
    directory = base / "cpp-monolith"
    directory.mkdir(parents=True, exist_ok=True)
    commands: list[tuple[str, ...]] = []
    for index in range(CPP_UNITS):
        source = directory / f"unit{index:05d}.cpp"
        obj = directory / f"unit{index:05d}.o"
        write_if_changed(source, cpp_source(index, CPP_UNITS, CPP_ROUTINES))
        if not obj.is_file() or obj.stat().st_mtime_ns < source.stat().st_mtime_ns:
            commands.append(("g++", "-c", "-O2", "-g", "-fno-exceptions",
                             "-fno-rtti", "-fno-stack-protector", str(source), "-o", str(obj)))
    start = directory / "start.cpp"
    calls = [
        "namespace generated_linker_showcase { namespace unit_00000 {",
        *[f"unsigned long extended_computation_routine_{i:02d}(unsigned long, unsigned);"
          for i in range(CPP_ROUTINES)],
        "}}",
        'extern "C" void _start() {',
        "  unsigned long result = 7;",
        *[("  result ^= generated_linker_showcase::unit_00000::"
           f"extended_computation_routine_{i:02d}(result + {i + 1}, {CPP_UNITS - 1});")
          for i in range(CPP_ROUTINES)],
        '  __asm__ volatile("mov $60, %%rax; xor %%rdi, %%rdi; syscall" ::: "rax", "rdi");',
        "  __builtin_unreachable();",
        "}",
    ]
    write_if_changed(start, "\n".join(calls) + "\n")
    start_obj = directory / "start.o"
    if not start_obj.is_file() or start_obj.stat().st_mtime_ns < start.stat().st_mtime_ns:
        commands.append(("g++", "-c", "-O2", "-g", "-fno-exceptions", "-fno-rtti",
                         "-fno-stack-protector", str(start), "-o", str(start_obj)))
    score = directory / "score.cpp"
    score_text = f"""namespace generated_linker_showcase {{ namespace unit_00000 {{
unsigned long extended_computation_routine_00(unsigned long, unsigned);
}}}}
extern "C" unsigned score(void) {{
  volatile unsigned long result =
      generated_linker_showcase::unit_00000::extended_computation_routine_00(7, {CPP_UNITS - 1});
  (void)result;
  return 0xc0decafeu;
}}
"""
    write_if_changed(score, score_text)
    score_obj = directory / "score.o"
    if not score_obj.is_file() or score_obj.stat().st_mtime_ns < score.stat().st_mtime_ns:
        commands.append(("g++", "-c", "-O2", "-g", "-fPIC", "-fno-exceptions", "-fno-rtti",
                         "-fno-stack-protector", str(score), "-o", str(score_obj)))
    compile_many(commands, jobs, "C++ monolith and SDK")
    objects = [start_obj] + [directory / f"unit{i:05d}.o" for i in range(CPP_UNITS)]
    response = directory / "link.rsp"
    write_if_changed(response, "\n".join(shlex.quote(str(p)) for p in objects) + "\n")
    sdk_objects = [score_obj] + objects[1:]
    sdk_response = directory / "sdk-link.rsp"
    sdk_args = [str(p) for p in sdk_objects] + [
        "-shared", "-soname", "libgenerated-sdk.so", "-z", "now"]
    write_if_changed(sdk_response, "\n".join(shlex.quote(a) for a in sdk_args) + "\n")
    return [
        {
            "name": "cpp-monolith",
            "cwd": directory,
            "args": (f"@{response}",),
            "verify": ("exit", 0),
            "needs_entry": True,
            "inputs": objects,
        },
        {
            "name": "cpp-sdk",
            "cwd": directory,
            "args": (f"@{sdk_response}",),
            "verify": ("dso", 0xC0DECAFE),
            "needs_entry": False,
            "inputs": sdk_objects,
        },
    ]


def dso_source(index: int, exports: int) -> str:
    lines = []
    for export in range(exports):
        constant = index * exports + export + 11
        lines.append(
            f"unsigned registry_unit_{index:05d}_operation_{export}(unsigned x) "
            f"{{ return x * 33u + {constant}u; }}")
    return "\n".join(lines) + "\n"


def prepare_dso(base: Path, jobs: int) -> dict:
    directory = base / "shared-registry"
    directory.mkdir(parents=True, exist_ok=True)
    commands: list[tuple[str, ...]] = []
    for index in range(DSO_UNITS):
        source = directory / f"unit{index:05d}.c"
        obj = directory / f"unit{index:05d}.o"
        write_if_changed(source, dso_source(index, DSO_EXPORTS))
        if not obj.is_file() or obj.stat().st_mtime_ns < source.stat().st_mtime_ns:
            commands.append(("cc", "-c", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                             str(source), "-o", str(obj)))
    score_source = directory / "score.c"
    score_lines = [
        *[f"unsigned registry_unit_{i:05d}_operation_0(unsigned);" for i in range(DSO_UNITS)],
        "unsigned score(void) {",
        "  unsigned value = 11u;",
        *[f"  value = registry_unit_{i:05d}_operation_0(value);" for i in range(DSO_UNITS)],
        "  return value;",
        "}",
    ]
    write_if_changed(score_source, "\n".join(score_lines) + "\n")
    score_obj = directory / "score.o"
    if not score_obj.is_file() or score_obj.stat().st_mtime_ns < score_source.stat().st_mtime_ns:
        commands.append(("cc", "-c", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                         str(score_source), "-o", str(score_obj)))
    compile_many(commands, jobs, "shared registry")
    expected = 11
    for index in range(DSO_UNITS):
        expected = (expected * 33 + index * DSO_EXPORTS + 11) & 0xFFFFFFFF
    objects = [score_obj] + [directory / f"unit{i:05d}.o" for i in range(DSO_UNITS)]
    response = directory / "link.rsp"
    args = [str(p) for p in objects] + ["-shared", "-soname", "libregistry.so", "-z", "now"]
    write_if_changed(response, "\n".join(shlex.quote(a) for a in args) + "\n")
    return {
        "name": "shared-registry",
        "cwd": directory,
        "args": (f"@{response}",),
        "verify": ("dso", expected),
        "needs_entry": False,
        "inputs": objects,
    }


def prepare_mega_dso(base: Path, jobs: int) -> dict:
    directory = base / "generated-api-server"
    directory.mkdir(parents=True, exist_ok=True)
    commands: list[tuple[str, ...]] = []
    for index in range(MEGA_DSO_UNITS):
        source = directory / f"endpoint{index:05d}.c"
        obj = directory / f"endpoint{index:05d}.o"
        write_if_changed(source, dso_source(index, MEGA_DSO_EXPORTS))
        if not obj.is_file() or obj.stat().st_mtime_ns < source.stat().st_mtime_ns:
            commands.append(("cc", "-c", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                             str(source), "-o", str(obj)))
    score_source = directory / "score.c"
    score_lines = [
        *[f"unsigned registry_unit_{i:05d}_operation_0(unsigned);"
          for i in range(MEGA_DSO_UNITS)],
        "unsigned score(void) {",
        "  unsigned value = 11u;",
        *[f"  value = registry_unit_{i:05d}_operation_0(value);"
          for i in range(MEGA_DSO_UNITS)],
        "  return value;",
        "}",
    ]
    write_if_changed(score_source, "\n".join(score_lines) + "\n")
    score_obj = directory / "score.o"
    if not score_obj.is_file() or score_obj.stat().st_mtime_ns < score_source.stat().st_mtime_ns:
        commands.append(("cc", "-c", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                         str(score_source), "-o", str(score_obj)))
    compile_many(commands, jobs, "generated API server")
    expected = 11
    for index in range(MEGA_DSO_UNITS):
        expected = (expected * 33 + index * MEGA_DSO_EXPORTS + 11) & 0xFFFFFFFF
    objects = [score_obj] + [directory / f"endpoint{i:05d}.o" for i in range(MEGA_DSO_UNITS)]
    response = directory / "link.rsp"
    link_args = [str(p) for p in objects] + [
        "-shared", "-soname", "libgenerated-api-server.so", "-z", "now"]
    write_if_changed(response, "\n".join(shlex.quote(a) for a in link_args) + "\n")
    return {
        "name": "generated-api-server",
        "cwd": directory,
        "args": (f"@{response}",),
        "verify": ("dso", expected),
        "needs_entry": False,
        "inputs": objects,
    }


def prepare_api_consumer(base: Path, jobs: int) -> dict:
    """A DSO importing a broad slice of the generated API server.

    The exporter benchmark above stresses construction of a 524k-name dynamic
    surface.  This complementary shape makes one large object reference one
    function per endpoint, plus data and TLS, through that same surface.  It
    therefore measures DSO lookup, import resolution, PLT/GOT allocation and
    dynamic-relocation emission rather than another self-contained exporter.
    """
    provider_dir = base / "generated-api-server"
    directory = base / "generated-api-consumer"
    directory.mkdir(parents=True, exist_ok=True)
    endpoint_objects = [
        provider_dir / f"endpoint{index:05d}.o"
        for index in range(API_CONSUMER_IMPORTS)
    ]
    missing = [path for path in endpoint_objects if not path.is_file()]
    if missing:
        raise RuntimeError(
            "generated API consumer requires prepare_mega_dso first; "
            f"missing {len(missing)} endpoint objects"
        )

    state_source = directory / "provider-state.c"
    write_if_changed(
        state_source,
        "unsigned generated_api_data = 17u;\n"
        "__thread unsigned generated_api_tls = 19u;\n",
    )
    state_obj = directory / "provider-state.o"
    commands: list[tuple[str, ...]] = []
    if not state_obj.is_file() or state_obj.stat().st_mtime_ns < state_source.stat().st_mtime_ns:
        commands.append((
            "cc", "-c", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
            str(state_source), "-o", str(state_obj),
        ))

    consumer_source = directory / "consumer.c"
    consumer_lines = [
        *[
            f"unsigned registry_unit_{index:05d}_operation_0(unsigned);"
            for index in range(API_CONSUMER_IMPORTS)
        ],
        "extern unsigned generated_api_data;",
        "extern __thread unsigned generated_api_tls;",
        "unsigned score(void) {",
        "  unsigned value = 11u;",
        *[
            f"  value = registry_unit_{index:05d}_operation_0(value);"
            for index in range(API_CONSUMER_IMPORTS)
        ],
        "  return value + generated_api_data + generated_api_tls;",
        "}",
    ]
    write_if_changed(consumer_source, "\n".join(consumer_lines) + "\n")
    consumer_obj = directory / "consumer.o"
    if not consumer_obj.is_file() or consumer_obj.stat().st_mtime_ns < consumer_source.stat().st_mtime_ns:
        commands.append((
            "cc", "-c", "-O1", "-fPIC", "-fno-asynchronous-unwind-tables",
            str(consumer_source), "-o", str(consumer_obj),
        ))
    compile_many(commands, jobs, "generated API provider and consumer")

    provider = directory / "libgenerated-api-provider.so"
    provider_inputs = [state_obj, *endpoint_objects]
    newest_input = max(path.stat().st_mtime_ns for path in provider_inputs)
    if not provider.is_file() or provider.stat().st_mtime_ns < newest_input:
        response = directory / "provider.rsp"
        write_if_changed(
            response,
            "\n".join(shlex.quote(str(path)) for path in provider_inputs) + "\n",
        )
        temporary = provider.with_name(provider.name + ".building")
        temporary.unlink(missing_ok=True)
        subprocess.run([
            "cc", "-shared", "-Wl,--hash-style=gnu",
            "-Wl,-soname,libgenerated-api-provider.so",
            "-o", str(temporary), f"@{response}",
        ], check=True)
        os.replace(temporary, provider)

    expected = 11
    for index in range(API_CONSUMER_IMPORTS):
        expected = (expected * 33 + index * MEGA_DSO_EXPORTS + 11) & 0xFFFFFFFF
    expected = (expected + 17 + 19) & 0xFFFFFFFF
    response = directory / "link.rsp"
    link_args = [
        str(consumer_obj),
        str(provider),
        "-shared",
        "-soname",
        "libgenerated-api-consumer.so",
        "-z",
        "relro",
        "-z",
        "now",
        "--as-needed",
        "--hash-style=gnu",
        "-rpath",
        str(directory),
    ]
    write_if_changed(response, "\n".join(shlex.quote(arg) for arg in link_args) + "\n")
    return {
        "name": "generated-api-consumer",
        "cwd": directory,
        "args": (f"@{response}",),
        "verify": ("dso", expected),
        "needs_entry": False,
        "inputs": [consumer_obj, provider],
    }


def archive_source(index: int, members: int) -> str:
    if index + 1 == members:
        return f"unsigned archive_service_{index:05d}(unsigned x) {{ return x + {index + 3}u; }}\n"
    return (f"unsigned archive_service_{index + 1:05d}(unsigned);\n"
            f"unsigned archive_service_{index:05d}(unsigned x) "
            f"{{ return archive_service_{index + 1:05d}(x * 33u + {index + 3}u); }}\n")


def prepare_archive(base: Path, jobs: int) -> dict:
    directory = base / "archive-service"
    directory.mkdir(parents=True, exist_ok=True)
    commands: list[tuple[str, ...]] = []
    for index in range(ARCHIVE_MEMBERS):
        source = directory / f"member{index:05d}.c"
        obj = directory / f"member{index:05d}.o"
        write_if_changed(source, archive_source(index, ARCHIVE_MEMBERS))
        if not obj.is_file() or obj.stat().st_mtime_ns < source.stat().st_mtime_ns:
            commands.append(("cc", "-c", "-O2", "-fno-asynchronous-unwind-tables",
                             str(source), "-o", str(obj)))
    start = directory / "start.c"
    start_text = f"""unsigned archive_service_00000(unsigned);
void _start(void) {{
  (void)archive_service_00000(7u);
  __asm__ volatile("mov $60, %%rax; xor %%rdi, %%rdi; syscall" ::: "rax", "rdi");
  __builtin_unreachable();
}}
"""
    write_if_changed(start, start_text)
    start_obj = directory / "start.o"
    if not start_obj.is_file() or start_obj.stat().st_mtime_ns < start.stat().st_mtime_ns:
        commands.append(("cc", "-c", "-O2", "-fno-asynchronous-unwind-tables",
                         str(start), "-o", str(start_obj)))
    compile_many(commands, jobs, "archive service")
    archive = directory / "libservice.a"
    objects = [directory / f"member{i:05d}.o" for i in range(ARCHIVE_MEMBERS)]
    newest_object = max(obj.stat().st_mtime_ns for obj in objects)
    if (not archive.is_file() or archive.stat().st_size <= 8
            or archive.stat().st_mtime_ns < newest_object):
        print(f"==> archive service: indexing {len(objects)} members", flush=True)
        response = directory / "archive.rsp"
        write_if_changed(response, "\n".join(shlex.quote(str(p)) for p in objects) + "\n")
        build_archive(archive, response)
    return {
        "name": "archive-service",
        "cwd": directory,
        "args": (str(start_obj), str(archive)),
        "verify": ("exit", 0),
        "needs_entry": True,
        "inputs": [start_obj, archive],
    }


def prepare_vendor_sdk(base: Path, jobs: int) -> dict:
    directory = base / "vendor-sdk-consumer"
    directory.mkdir(parents=True, exist_ok=True)
    commands: list[tuple[str, ...]] = []
    for index in range(VENDOR_SDK_MEMBERS):
        source = directory / f"component{index:05d}.c"
        obj = directory / f"component{index:05d}.o"
        source_text = (
            f"unsigned vendor_sdk_component_{index:05d}(unsigned x) "
            f"{{ return x * 33u + {index + 7}u; }}\n")
        write_if_changed(source, source_text)
        if not obj.is_file() or obj.stat().st_mtime_ns < source.stat().st_mtime_ns:
            commands.append(("cc", "-c", "-O2", "-fno-asynchronous-unwind-tables",
                             str(source), "-o", str(obj)))
    selected = list(range(0, VENDOR_SDK_MEMBERS, VENDOR_SDK_SELECTION_STRIDE))
    start = directory / "start.c"
    start_lines = [
        *[f"unsigned vendor_sdk_component_{i:05d}(unsigned);" for i in selected],
        "void _start(void) {",
        "  volatile unsigned result = 11u;",
        *[f"  result = vendor_sdk_component_{i:05d}(result);" for i in selected],
        "  (void)result;",
        '  __asm__ volatile("mov $60, %%rax; xor %%rdi, %%rdi; syscall" ::: "rax", "rdi");',
        "  __builtin_unreachable();",
        "}",
    ]
    write_if_changed(start, "\n".join(start_lines) + "\n")
    start_obj = directory / "start.o"
    if not start_obj.is_file() or start_obj.stat().st_mtime_ns < start.stat().st_mtime_ns:
        commands.append(("cc", "-c", "-O2", "-fno-asynchronous-unwind-tables",
                         str(start), "-o", str(start_obj)))
    compile_many(commands, jobs, "vendor SDK")
    members = [directory / f"component{i:05d}.o" for i in range(VENDOR_SDK_MEMBERS)]
    archive = directory / "libvendor-sdk.a"
    newest_object = max(obj.stat().st_mtime_ns for obj in members)
    if (not archive.is_file() or archive.stat().st_size <= 8
            or archive.stat().st_mtime_ns < newest_object):
        print(f"==> vendor SDK: indexing {len(members)} members", flush=True)
        response = directory / "archive.rsp"
        write_if_changed(response, "\n".join(shlex.quote(str(p)) for p in members) + "\n")
        build_archive(archive, response)
    return {
        "name": "vendor-sdk-consumer",
        "cwd": directory,
        "args": (str(start_obj), str(archive)),
        "verify": ("exit", 0),
        "needs_entry": True,
        "inputs": [start_obj, archive],
    }


def corpus_fingerprints(workloads: list[dict]) -> dict[str, str]:
    file_digests: dict[Path, bytes] = {}

    def file_digest(path: Path) -> bytes:
        path = path.resolve()
        if path not in file_digests:
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            file_digests[path] = digest.digest()
        return file_digests[path]

    fingerprints = {}
    for workload in workloads:
        digest = hashlib.sha256()
        digest.update(workload["name"].encode() + b"\0")
        for arg in workload["args"]:
            digest.update(arg.encode() + b"\0")
            if arg.startswith("@"):
                digest.update(file_digest(Path(arg[1:])))
        for path in workload["inputs"]:
            digest.update(str(path).encode() + b"\0")
            digest.update(file_digest(path))
        fingerprints[workload["name"]] = digest.hexdigest()
    return fingerprints


def validate_linkers(scorecard) -> None:
    artifacts = (
        ("Bald", scorecard.BALD, scorecard.PGO_PROFILE, scorecard.PGO_STAMP),
        ("Wild", scorecard.WILD, scorecard.WILD_PGO_PROFILE, scorecard.WILD_PGO_STAMP),
        ("Reld", scorecard.RELD, scorecard.RELD_PGO_PROFILE, scorecard.RELD_PGO_STAMP),
        ("Mold", scorecard.MOLD, scorecard.MOLD_PGO_PROFILE, scorecard.MOLD_PGO_STAMP),
    )
    for name, binary, profile, stamp in artifacts:
        if not binary.is_file() or not profile.is_file() or not stamp.is_file():
            raise SystemExit(f"{name} PGO binary, profile, or stamp is missing")
        profile_hash = scorecard.sha256(profile)
        if stamp.read_text().strip() != profile_hash:
            raise SystemExit(f"{name} PGO stamp does not match its profile")
        if binary.stat().st_mtime_ns > stamp.stat().st_mtime_ns:
            raise SystemExit(f"{name} binary is newer than its PGO stamp")
    for name, stamp in (
        ("Wild", scorecard.WILD_PGO_TRAINING_STAMP),
        ("Reld", scorecard.RELD_PGO_TRAINING_STAMP),
        ("Mold", scorecard.MOLD_PGO_TRAINING_STAMP),
    ):
        if not stamp.is_file():
            raise SystemExit(f"{name} PGO corpus/source training stamp is missing")


def corpus_size(workload: dict) -> int:
    return sum(path.stat().st_size for path in workload["inputs"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--result", type=Path, default=DEFAULT_RESULT)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--jobs", type=int, default=min(48, os.cpu_count() or 1))
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    if args.rounds < 3 or args.jobs < 1:
        parser.error("--rounds must be at least 3 and --jobs must be positive")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)

    manifest = {
        "generator_version": GENERATOR_VERSION,
        "cpp_units": CPP_UNITS,
        "cpp_routines": CPP_ROUTINES,
        "dso_units": DSO_UNITS,
        "dso_exports": DSO_EXPORTS,
        "archive_members": ARCHIVE_MEMBERS,
        "mega_dso_units": MEGA_DSO_UNITS,
        "mega_dso_exports": MEGA_DSO_EXPORTS,
        "vendor_sdk_members": VENDOR_SDK_MEMBERS,
        "vendor_sdk_selection_stride": VENDOR_SDK_SELECTION_STRIDE,
        "api_consumer_imports": API_CONSUMER_IMPORTS,
    }
    args.corpus.mkdir(parents=True, exist_ok=True)
    manifest_path = args.corpus / "manifest.json"
    if manifest_path.is_file():
        previous = json.loads(manifest_path.read_text())
        conflicts = {key: (previous[key], value) for key, value in manifest.items()
                     if key in previous and previous[key] != value}
        # Version 2 is an additive workload over the unchanged version-1
        # fixtures. Reuse those expensive generated objects in place; any
        # other disagreement still requires a new corpus root.
        if conflicts == {"generator_version": (1, GENERATOR_VERSION)}:
            print(f"==> upgrading additive showcase manifest in {args.corpus}")
        elif conflicts:
            raise SystemExit(
                f"{args.corpus} was generated with conflicting parameters {conflicts}; "
                "use a new --corpus")
    write_if_changed(manifest_path, json.dumps(manifest, indent=2) + "\n")

    mega_dso = prepare_mega_dso(args.corpus, args.jobs)
    workloads = [
        *prepare_cpp(args.corpus, args.jobs),
        prepare_dso(args.corpus, args.jobs),
        mega_dso,
        prepare_api_consumer(args.corpus, args.jobs),
        prepare_archive(args.corpus, args.jobs),
        prepare_vendor_sdk(args.corpus, args.jobs),
    ]
    print("==> prepared corpus")
    for workload in workloads:
        total = corpus_size(workload)
        print(f"    {workload['name']:<18} {len(workload['inputs']):>6} direct inputs, "
              f"{total / (1024 ** 2):8.1f} MiB")
    if args.prepare_only:
        return 0

    scorecard = load_scorecard()
    preparation = scorecard.prepare()
    validate_linkers(scorecard)
    scorecard_workloads = [
        scorecard.Workload(
            workload["name"],
            "showcase",
            workload["cwd"],
            workload["args"],
            workload["verify"],
            workload["needs_entry"],
        )
        for workload in workloads
    ]
    print("==> resolving and hashing actual showcase linker inputs", flush=True)
    resolved_manifests = {
        workload.name: scorecard.resolved_input_manifest(workload)
        for workload in scorecard_workloads
    }
    load_average_start = list(os.getloadavg())
    host_controls_start = scorecard.host_controls()
    runner = scorecard.Runner()
    rows = []
    print(f"\n== linker-heavy showcase ({args.rounds} balanced rounds) ==")
    print("memory: cgroup memory.peak when complete; otherwise sampled aggregate RSS")
    print("workload          set      rival bald med/min  rival med/min  R/B speedup 95% CI  "
          " CPU ms B/R     memory MiB B/R out MiB B/R")
    for wl in scorecard_workloads:
        row = scorecard.benchmark_cell(runner, wl, args.rounds, None, "default")
        rows.append(row)
        scorecard.print_cell(row)

    scorecard.assert_manifest_inputs_unchanged(list(resolved_manifests.values()))

    report = {
        "schema": "bald.linker-heavy-showcase",
        "version": 4,
        "provenance": {
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "host": platform.node(),
            "cpu": scorecard.cpu_model(),
            "available_cpus": len(scorecard.available_cpu_ids()),
            "load_average_start": load_average_start,
            "load_average_end": list(os.getloadavg()),
            "host_controls_start": host_controls_start,
            "host_controls_end": scorecard.host_controls(),
            "bald_git": scorecard.git_identity(ROOT),
            "bald_source_sha256": preparation["bald_source_sha256"],
            "bald_sha256": scorecard.sha256(scorecard.BALD),
            "bald_pgo_sha256": scorecard.sha256(scorecard.PGO_PROFILE),
            "wild_git": scorecard.git_identity(scorecard.WILD_REPO),
            "wild_source_sha256": preparation["wild_source_sha256"],
            "wild_sha256": scorecard.sha256(scorecard.WILD),
            "wild_pgo_sha256": scorecard.sha256(scorecard.WILD_PGO_PROFILE),
            "reld_git": scorecard.git_identity(scorecard.RELD_REPO),
            "reld_source_sha256": preparation["reld_source_sha256"],
            "reld_sha256": scorecard.sha256(scorecard.RELD),
            "reld_pgo_sha256": scorecard.sha256(scorecard.RELD_PGO_PROFILE),
            "reld_pgo_training_key": scorecard.RELD_PGO_TRAINING_STAMP.read_text().strip(),
            "reld_engine": "native reld forced with --engine=reld",
            "mold_git": scorecard.git_identity(scorecard.MOLD_REPO),
            "mold_source_sha256": preparation["mold_source_sha256"],
            "mold_sha256": scorecard.sha256(scorecard.MOLD),
            "mold_pgo_sha256": scorecard.sha256(scorecard.MOLD_PGO_PROFILE),
            "mold_pgo_training_key": scorecard.MOLD_PGO_TRAINING_STAMP.read_text().strip(),
            "corpus": str(args.corpus),
            "corpus_fingerprints": corpus_fingerprints(workloads),
            "resolved_input_manifests": resolved_manifests,
            "manifest": manifest,
            "protocol": ("precompiled non-LTO inputs; direct linker exec; fresh outputs; "
                         "BALD_CACHE=0; warm inputs; balanced seeded arm rounds; "
                         "outputs executed; resolved inputs revalidated after measurement; "
                         f"estimand={scorecard.bench_stats.ESTIMAND}"),
        },
        "standings": rows,
    }
    args.result.parent.mkdir(parents=True, exist_ok=True)
    args.result.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\nshowcase JSON: {args.result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
