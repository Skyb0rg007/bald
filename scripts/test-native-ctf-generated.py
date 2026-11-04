#!/usr/bin/env python3
"""Deterministic generated GCC/libctf differentials for native CTF linking.

python3 scripts/test-native-ctf-generated.py --bald target/release/bald \
    --work /tmp/generated-ctf --seeds 200
python3 scripts/test-native-ctf-generated.py --bald target/release/bald \
    --work /tmp/generated-ctf32 --seeds 20 --ilp32

Every seed compiles four independent translation units and exercises raw,
reversed, compressed, partial, repeated, incremental and archive links. GNU's
public libctf API independently decodes both outputs. The shared oracle compares
graphs without depending on type IDs or dictionary ordering. No third-party
Python packages are required. GNU x86-64/i386 tools and GCC -m32 are required.
Sources, commands and per-case results persist. Separate source-graph proofs
cover two layouts where GNU intentionally loses or modifies input metadata.
"""

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import struct
import sys
import time
import zlib


def load_oracle():
    source = Path(__file__).with_name("test-native-ctf.py")
    spec = importlib.util.spec_from_file_location("native_ctf_oracle", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_for(seed, unit, unconflicted=False, ambiguous=False):
    rng = random.Random(seed)
    length = rng.randrange(3, 16)
    count = rng.randrange(2, 19)
    width = rng.randrange(1, 16)
    signed_width = rng.randrange(1, 16)
    extra = rng.randrange(1, 9)
    enum_start = rng.randrange(-2000, 2000)
    scalar = rng.choice(["int", "long", "unsigned", "short", "double", "long double"])
    # GNU's host-built ILP32 linker mishandles 12-byte long-double alignment.
    # The strict model1 corpus uses 8-byte doubles; separate source-provenance
    # regressions retain the incompatible long-double/packed cases.
    if unconflicted and scalar == "long double":
        scalar = "double"
    alias_depth = rng.randrange(1, 12)
    clash_scalar = "int" if unconflicted else ["int", "long long", "double", "short"][unit]
    clashes = seed % 3 != 0 and not unconflicted
    concrete = seed % 3 != 1 or unit != 0
    leaf = "long double" if ambiguous and unit >= 2 else "long"
    lines = [f"/* generated seed={seed} unit={unit} */", "#include <stddef.h>"]
    for index in range(length):
        lines.append(f"struct recursive_{index};")
    for index in range(length):
        lines.append(
            f"struct recursive_{index} {{ struct recursive_{(index + 1) % length} *next; "
            f"struct recursive_{(index + extra) % length} *peer; {scalar} value; "
            f"unsigned flags:{width}; signed delta:{signed_width}; }};"
        )
    lines += [
        f"enum shared_enum {{ SHARED_NEG = {enum_start}, SHARED_ZERO = 0, SHARED_POS = {enum_start + 4000} }};",
        "struct incomplete;",
    ]
    if concrete:
        lines.append(f"struct incomplete {{ {leaf} payload; struct recursive_0 *entry; }};")
    # A shared spelling with different enum values forces enumerator/name
    # conflict handling as well as incompatible struct definitions.
    value = unit if clashes else 0
    lines += [
        f"enum local_enum {{ LOCAL_A = {enum_start + value}, LOCAL_B = {enum_start + 100 + value} }};",
        f"struct clash {{ {clash_scalar if clashes else 'int'} field; enum local_enum state; "
        f"unsigned data[{count + value}]; struct incomplete *forward; }};",
        "typedef const volatile struct recursive_0 *restrict qualified_0;",
    ]
    for index in range(1, alias_depth + 1):
        lines.append(f"typedef qualified_{index - 1} qualified_{index};")
    lines += [
        f"typedef int (*callback)(qualified_{alias_depth}, enum shared_enum, const char *, ...);",
        f"union shared_union {{ long number; {'double' if unconflicted else 'long double'} wide; "
        f"unsigned char bytes[{((count + 15) // 16) * 16 if unconflicted else count}]; "
        "struct recursive_0 *node; callback call; };",
        f"struct aggregate {{ union shared_union u; enum shared_enum e; "
        f"{scalar} matrix[{extra}][{count}]; struct incomplete *forward; "
        "union { int signed_value; unsigned raw_value; }; "
        "struct { char c; long d; } nested; "
        f"unsigned first:{width}; unsigned :0; unsigned second:{signed_width}; "
        f"enum shared_enum enum_bits:{14 + seed % 3}; }};",
        f"struct flexible_{unit} {{ unsigned count; {scalar} values[]; }};",
        f"static struct clash local_value;",
        (f"static {clash_scalar} local_function(struct clash *value) {{ return value ? ({clash_scalar})value->field : 0; }}"
         if ambiguous else f"static {clash_scalar} local_function({clash_scalar} value) {{ return value + ({clash_scalar})local_value.field; }}"),
        f"struct recursive_0 recursive_global_{seed}_{unit};",
        f"struct clash clash_global_{seed}_{unit};",
        f"struct aggregate aggregate_global_{seed}_{unit};",
        f"struct flexible_{unit} flexible_global_{seed}_{unit};",
        f"qualified_{alias_depth} qualified_global_{seed}_{unit};",
        f"_Complex double complex_global_{seed}_{unit};",
        f"callback callback_global_{seed}_{unit};",
        f"int function_{seed}_{unit}(struct recursive_0 *node, struct incomplete *p, enum shared_enum e, ...) {{",
        f"  return (int)local_function({'&local_value' if ambiguous else '1'}) + (node != 0) + (p != 0) + (int)e;",
        "}",
    ]
    return "\n".join(lines) + "\n"


def compress_object(base, args, source, output, raw):
    base.run([args.objcopy, "--dump-section", f".ctf={raw}", source])
    encoded = bytearray(raw.read_bytes())
    assert encoded[:2] in (b"\xf2\xdf", b"\xdf\xf2") and encoded[2] == 4
    endian = "<" if encoded[:2] == b"\xf2\xdf" else ">"
    expected = struct.unpack_from(endian + "I", encoded, 44)[0] + struct.unpack_from(endian + "I", encoded, 48)[0]
    payload = zlib.decompress(encoded[52:]) if encoded[3] & 1 else encoded[52:]
    assert len(payload) == expected
    encoded[3] |= 1
    raw.write_bytes(encoded[:52] + zlib.compress(payload, 9))
    base.run([args.objcopy, "--update-section", f".ctf={raw}", source, output])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--snapshot", type=Path, help="reuse a precreated immutable binary copy with the same SHA-256 as --bald")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--reference", default="ld.bfd")
    parser.add_argument("--objcopy", default="objcopy")
    parser.add_argument("--ar", default="ar")
    parser.add_argument("--seeds", type=int, default=200)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--ilp32", action="store_true", help="exercise unconflicted 32-bit ABI corpus with explicit-model GNU API reference")
    parser.add_argument("--stop-on-failure", action="store_true")
    args = parser.parse_args()
    assert args.seeds > 0 and args.start >= 0
    base = load_oracle()
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    args.bald = args.bald.resolve()
    for tool in [args.cc, args.reference, args.objcopy, args.ar]:
        if not shutil.which(tool):
            raise RuntimeError(f"missing required tool: {tool}")
    # argv[0] explicitly selects GNU compatibility, independently of filename of
    # the Cargo-built binary. No CTF input may load the development oracle.
    snapshot = args.snapshot.resolve() if args.snapshot else args.work / "bald-snapshot"
    if args.snapshot:
        assert snapshot.is_file() and os.access(snapshot, os.X_OK), "shared binary snapshot must exist and be executable"
        assert hashlib.sha256(snapshot.read_bytes()).digest() == hashlib.sha256(args.bald.read_bytes()).digest(), "shared snapshot differs from requested binary"
    else:
        shutil.copyfile(args.bald, snapshot)
        snapshot.chmod(0o700)
    driver = args.work / "ld"
    driver.unlink(missing_ok=True)
    driver.symlink_to(snapshot)
    shim = base.denial_shim(args.work, args.cc)
    env = {**os.environ, "BALD_CACHE": "0", "LD_PRELOAD": str(shim)}
    probe = base.run([sys.executable, "-c", "import ctypes; ctypes.CDLL('libctf.so.0')"], env=env, check=False)
    assert probe.returncode == 98, "dlopen guard must intercept its positive control"
    assert "libctf" not in base.run(["readelf", "-d", args.bald]).stdout
    oracle = base.Oracle()
    graph_spec = importlib.util.spec_from_file_location("native_ctf_graphs", Path(__file__).with_name("test-native-ctf-graphs.py"))
    graphs = importlib.util.module_from_spec(graph_spec)
    graph_spec.loader.exec_module(graphs)
    api = None
    be = None
    model_shim = None
    if args.ilp32:
        api_source = Path(__file__).with_name("test-native-ctf-graphs.py")
        api_spec = importlib.util.spec_from_file_location("native_ctf_api", api_source)
        api_module = importlib.util.module_from_spec(api_spec)
        api_spec.loader.exec_module(api_module)
        api = api_module.Api()
        be_spec = importlib.util.spec_from_file_location("native_ctf_be", Path(__file__).with_name("test-native-ctf-be.py"))
        be = importlib.util.module_from_spec(be_spec)
        be_spec.loader.exec_module(be)
        model_shim = be.model1_shim(args.work)
    report = {"bald": str(args.bald), "binary_sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
              "snapshot": str(snapshot), "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "oracle_sha256": hashlib.sha256(Path(__file__).with_name("test-native-ctf.py").read_bytes()).hexdigest(),
              "compiler": base.run([args.cc, "--version"]).stdout.splitlines()[0],
              "reference": base.run([args.reference, "--version"]).stdout.splitlines()[0],
              "start_seed": args.start, "seeds": args.seeds, "ilp32": args.ilp32,
              "passed": [], "failed": [], "commands": []}
    report_path = args.work / "results.json"
    started = time.monotonic()

    def save():
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        report_path.write_text(json.dumps(report, indent=2) + "\n")

    for seed in range(args.start, args.start + args.seeds):
        work = args.work / f"seed-{seed:05d}"
        work.mkdir(exist_ok=True)
        # Different seeds exercise enum storage, signed chars and 32-bit CTF's
        # data model. All translation units of a seed share ABI options.
        options = []
        if seed % 4 == 0 and not args.ilp32:
            options.append("-fshort-enums")
        if seed % 5 == 0:
            options.append("-funsigned-char")
        if seed % 7 == 0 and not args.ilp32:
            options.append("-fpack-struct=1")
        ilp32 = args.ilp32
        if ilp32:
            options.append("-m32")
        emulation = ["-m", "elf_i386"] if ilp32 else []
        objects = []
        for unit in range(4):
            source = work / f"unit-{unit}.c"
            source.write_text(source_for(seed, unit, unconflicted=ilp32))
            obj = source.with_suffix(".o")
            command = [args.cc, "-gctf", "-O0", "-fPIC", "-fno-common", *options, "-c", str(source), "-o", str(obj)]
            report["commands"].append(command)
            base.run(command)
            objects.append(obj)
        compressed = work / "unit-0-compressed.o"
        compress_object(base, args, objects[0], compressed, work / "payload.ctf")
        archive = work / "inputs.a"
        archive.unlink(missing_ok=True)
        base.run([args.ar, "rcs", archive, *objects[:3]])

        def case(name, reference_args, native_args=None, api_inputs=None):
            ref, native = work / f"{name}.gnu.o", work / f"{name}.native.o"
            ref.unlink(missing_ok=True)
            native.unlink(missing_ok=True)
            commands = [[args.reference, *emulation, "-r", *map(str, reference_args), "-o", str(ref)],
                        [str(driver), "--no-fork", "--threads=1", *emulation, "-r", *map(str, native_args or reference_args), "-o", str(native)]]
            report["commands"].extend(commands)
            try:
                base.run(commands[0])
                if api is not None:
                    # GNU ld defaults CTF to the host LP64 model even for
                    # ELF32. Keep its ELF and replace ONLY its CTF with GNU's
                    # explicit ILP32-model public linker result. The untouched
                    # GNU output is retained as evidence of this oracle bug.
                    unchanged = work / f"{name}.gnu-default-model.o"
                    shutil.copyfile(ref, unchanged)
                    raw = work / f"{name}.gnu-model1.ctf"
                    be.model1_reference(api_inputs or reference_args, raw, model_shim)
                    base.run([args.objcopy, "--update-section", f".ctf={raw}", unchanged, ref])
                base.run(commands[1], env=env)
                base.compare(oracle, ref, native, work / name)
                report["passed"].append({"seed": seed, "case": name})
            except Exception as error:
                report["failed"].append({"seed": seed, "case": name, "error": str(error)[:12000]})
                print(f"FAIL seed={seed} case={name}: {error}", flush=True)
                save()
                if args.stop_on_failure:
                    raise
                return None, None
            return ref, native

        ref, native = case("combined", objects[:3])
        if native and seed % 3 != 1:
            try:
                graphs.source_closure_proof(graphs.Api(), oracle, objects[:3], native,
                                            work / "combined-source-proof", constructor_owners=False)
                report["bulk_source_provenance_cases"] = report.get("bulk_source_provenance_cases", 0) + 1
            except AssertionError as error:
                report["failed"].append({"seed": seed, "case": "combined-source-proof", "error": str(error)})
                print(f"FAIL seed={seed} source provenance: {error}", flush=True)
        case("reversed", list(reversed(objects[:3])))
        case("compressed", [compressed, *objects[1:3]])
        partial_ref, partial_native = case("partial", objects[:2])
        if partial_native:
            case("partial-plus-input", [partial_ref, objects[2]], [partial_native, objects[2]])
            # Cross-consumption checks that the native reader understands GNU
            # producer archives and symbol tables, not only its own output.
            case("gnu-partial-plus-input", [partial_ref, objects[2]])
        if native:
            ref_relink, native_relink = case("relink", [ref], [native])
            if native_relink:
                case("relink-twice", [ref_relink], [native_relink])
            case("relink-plus-input", [ref, objects[3]], [native, objects[3]])
            case("gnu-output-relink", [ref])
        case("archive-whole", ["--whole-archive", archive, "--no-whole-archive"], api_inputs=objects[:3])
        case("archive-extraction", ["-u", f"function_{seed}_0", archive], api_inputs=objects[:1])
        save()
        print(f"seed {seed}: {len(report['passed'])} passed, {len(report['failed'])} failed", flush=True)
    # GNU intentionally replaces pointers to conflicting concrete tags with
    # forwards, and its ILP32 union linker can round a packed size upward. Both
    # are excluded from strict parity cases. Retain them as stronger independent
    # checks against the original compiler-produced graphs, including per-CU
    # binding association, exact root flags and expected private multiplicity.
    for name, seed, ilp32 in [("ambiguous-concrete-pointers", 1, False), ("packed-ilp32-layout", 0, True)]:
        work = args.work / name
        work.mkdir(exist_ok=True)
        objects = []
        options = ["-m32", "-fpack-struct=1", "-fshort-enums"] if ilp32 else []
        for unit in range(3):
            source = work / f"unit-{unit}.c"
            source.write_text(source_for(seed, unit, ambiguous=not ilp32))
            obj = source.with_suffix(".o")
            base.run([args.cc, "-gctf", "-O0", "-fPIC", *options, "-c", source, "-o", obj])
            objects.append(obj)
        native, reference = work / "native.o", work / "gnu.o"
        emulation = ["-m", "elf_i386"] if ilp32 else []
        base.run([driver, "--no-fork", "--threads=1", *emulation, "-r", *objects, "-o", native], env=env)
        base.run([args.reference, *emulation, "-r", *objects, "-o", reference])
        if ilp32:
            # Isolate the packed-layout difference from GNU's separate default
            # data-model error. The negative control uses model1 throughout,
            # including GNU's internally created conflict dictionaries.
            if be is None:
                be_spec = importlib.util.spec_from_file_location("native_ctf_be", Path(__file__).with_name("test-native-ctf-be.py"))
                be = importlib.util.module_from_spec(be_spec)
                be_spec.loader.exec_module(be)
                model_shim = be.model1_shim(args.work)
            raw = work / "gnu-model1.ctf"
            be.model1_reference(objects, raw, model_shim)
            original_reference = work / "gnu-default-model.o"
            shutil.copyfile(reference, original_reference)
            base.run([args.objcopy, "--update-section", f".ctf={raw}", original_reference, reference])
        try:
            graphs.source_closure_proof(graphs.Api(), oracle, objects, native, work / "native-source-proof", constructor_owners=False)
            try:
                graphs.source_closure_proof(graphs.Api(), oracle, objects, reference, work / "gnu-negative-control", constructor_owners=False)
            except AssertionError:
                report.setdefault("gnu_source_provenance", {})[name] = "GNU omits or modifies source type information; native source proof passes"
            else:
                # Future GNU versions may preserve these source details too.
                # Native must still pass the same exact source proof, and the
                # independent corrupt-member control below must always fail.
                report.setdefault("gnu_source_provenance", {})[name] = "GNU also preserves source type information"
            tampered = copy.deepcopy(oracle.graph(native))
            for index, (shape, refs) in enumerate(tampered["nodes"]):
                parsed = json.loads(shape)
                if parsed[0] == 6 and parsed[-1]:
                    parsed[-1][0][1] += 8
                    tampered["nodes"][index] = (json.dumps(parsed, sort_keys=True, separators=(",", ":")), refs)
                    break
            try:
                graphs.source_closure_proof(graphs.Api(), oracle, objects, native, work / "tamper-negative-control", actual_graph=tampered, constructor_owners=False)
            except AssertionError:
                pass
            else:
                raise AssertionError("source proof admitted intentionally modified member offset")
            report.setdefault("source_provenance_passed", []).append(name)
            print(f"PASS exact source provenance and negative controls: {name}", flush=True)
        except AssertionError as error:
            report["failed"].append({"case": name, "error": str(error)})
            print(f"FAIL source provenance {name}: {error}", flush=True)
    save()
    print(f"{len(report['passed'])} generated differentials passed; {len(report['failed'])} failed; artifacts {args.work}", flush=True)
    return int(bool(report["failed"]))


if __name__ == "__main__":
    sys.exit(main())
