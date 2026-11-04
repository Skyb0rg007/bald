#!/usr/bin/env python3
"""Real GCC/GNU ld CTF differentials through big-endian ELF32 and ELF64.

python3 scripts/test-native-ctf-be.py --bald target/ci-test/bald --work /tmp/ctf-be
Requires s390x-linux-gnu and powerpc64-linux-gnu GCC/binutils, installed normally
or extracted from Debian packages. PowerPC GCC's -m32 supplies genuine BE ELF32.
Use --s390-root/--powerpc-root for isolated tool roots containing usr/bin and
usr/lib/x86_64-linux-gnu. Missing tools fail unless --allow-missing is explicit.
Only the independent Python oracle loads libctf; every native link denies it.
"""

import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import zlib


SPEC = importlib.util.spec_from_file_location("ctf_oracle", Path(__file__).with_name("test-native-ctf.py"))
ORACLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ORACLE)
GRAPH_SPEC = importlib.util.spec_from_file_location("ctf_graphs", Path(__file__).with_name("test-native-ctf-graphs.py"))
GRAPHS = importlib.util.module_from_spec(GRAPH_SPEC)
GRAPH_SPEC.loader.exec_module(GRAPHS)

EXTRA_SOURCES = {
    "long_members": """
struct long_members { char prefix[536870912]; unsigned tail:3; long value; };
struct long_members long_members;
_Static_assert(sizeof(struct long_members) == 536870912ULL + 2 * sizeof(long), "compiler storage size");
_Static_assert(__builtin_offsetof(struct long_members, value) == 536870912ULL + sizeof(long), "compiler member offset");
""",
    "wide_bits": """
struct wide_bits { unsigned long long full:64; unsigned tail:1;
 signed long long signed_bits:63; unsigned long long last:1; };
struct wide_bits wide_bits;
struct flexible { unsigned count; char bytes[]; }; struct flexible flexible;
struct empty { }; struct empty empty;
struct anonymous { union { int signed_value; unsigned raw; };
 struct { char x; long y; } inner; }; struct anonymous anonymous;
struct zero_width { unsigned first:1; unsigned :0; unsigned second:1; };
struct zero_width zero_width;
_Complex float complex_float; _Complex double complex_double;
_Complex long double complex_long_double;
""",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tool(root, triple, name):
    if root:
        for directory in (root / "usr/bin", root / "bin"):
            candidate = directory / f"{triple}-{name}"
            if candidate.is_file():
                return str(candidate)
    return shutil.which(f"{triple}-{name}")


def default_root(name):
    candidate = Path("/workspace/tooling") / name
    return candidate if candidate.is_dir() else None


def model1_shim(work):
    """Set GNU output AND internally created child dictionaries to ILP32.

    GNU2.44's linker creates children with the native host model even after
    ctf_setmodel(output, ILP32). Only a separate oracle worker loads this shim;
    the production linker always uses the libctf-denial shim instead.
    """
    source = work / "gnu-ilp32-model.c"
    source.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
void *ctf_create(int *error) {
  static void *(*next)(int *);
  static int (*setmodel)(void *, int);
  if (!next) next = dlsym(RTLD_NEXT, "ctf_create");
  if (!setmodel) setmodel = dlsym(RTLD_NEXT, "ctf_setmodel");
  if (!next || !setmodel) abort();
  void *dictionary = next(error);
  if (dictionary && setmodel(dictionary, 1)) abort();
  return dictionary;
}
''')
    shared = work / "gnu-ilp32-model.so"
    ORACLE.run(["gcc", "-shared", "-fPIC", source, "-ldl", "-o", shared])
    return shared


def model1_reference(paths, output, shim, environment=None):
    """Write an independent GNU link with explicit model on every dictionary."""
    environment = dict(os.environ if environment is None else environment)
    environment["LD_PRELOAD"] = f"{shim}:libctf.so.0"
    ORACLE.run([sys.executable, Path(__file__).resolve(), "--gnu-ilp32-reference", output, *paths], env=environment)


def assert_elf(path, bits):
    header = path.read_bytes()[:16]
    assert header[:4] == b"\x7fELF", f"not ELF: {path}"
    assert header[4] == (1 if bits == 32 else 2), f"wrong ELF class: {path}"
    assert header[5] == 2, f"fixture/output is not big endian: {path}"


def assert_ctf_dictionaries_be(data):
    if data[:2] == b"\xdf\xf2":
        return
    magic, model, count, names, dictionaries = struct.unpack_from("<5Q", data)
    assert magic == 0x8B47F2A4D7623EEB and model in (1, 2) and count
    assert names <= len(data)
    for index in range(count):
        _, relative = struct.unpack_from("<2Q", data, 40 + index * 16)
        start = dictionaries + relative
        size = struct.unpack_from("<Q", data, start)[0]
        assert 8 <= size <= len(data) - start
        assert data[start + 8:start + 10] == b"\xdf\xf2", "native archive member lost BE encoding"


def large_member_dictionary(api, model):
    """GNU API creates independent long offsets; no native writer involved.

    All numeric fields in this restricted integer/array/struct dictionary are
    u32, including the two halves of extended sizes and long member offsets.
    Swap those words to BE while preserving byte strings and the preamble.
    A >4GiB declaration avoids GNU2.44's compact-header/long-member iterator bug.
    """
    dictionary = api.new(model)
    try:
        char = api.ok(dictionary, api.add_integer(dictionary, 1, b"char", C.byref(GRAPHS.base.Encoding(2, 0, 8))))
        integer = api.ok(dictionary, api.add_integer(dictionary, 1, b"int", C.byref(GRAPHS.base.Encoding(1, 0, 32))))
        array = api.ok(dictionary, api.add_array(dictionary, 0, C.byref(GRAPHS.base.Array(char, integer, 536870912))))
        large = api.ok(dictionary, api.add_struct_sized(dictionary, 1, b"large_metadata", (1 << 32) + 4))
        api.ok(dictionary, api.add_member_offset(dictionary, large, b"prefix", array, 0))
        api.ok(dictionary, api.add_member_offset(dictionary, large, b"value", integer, 1 << 35))
        api.ok(dictionary, api.add_objt_sym(dictionary, b"metadata_large", large))
        api.ok(dictionary, api.update(dictionary))
        data = api.encode(dictionary)
    finally:
        api.dict_close(dictionary)
    assert data[:3] == b"\xf2\xdf\x04" and not data[3] & 1
    string_offset = struct.unpack_from("<I", data, 44)[0]
    result = bytearray(data)
    result[:2] = b"\xdf\xf2"
    for offset in range(4, 52 + string_offset, 4):
        struct.pack_into(">I", result, offset, struct.unpack_from("<I", data, offset)[0])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--s390-root", type=Path, default=default_root("s390"))
    parser.add_argument("--powerpc-root", type=Path, default=default_root("ppc"))
    parser.add_argument("--allow-missing", action="store_true")
    args = parser.parse_args()
    args.bald = args.bald.resolve()
    work = args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix="bald-ctf-be-"))
    work.mkdir(parents=True, exist_ok=True)
    original_binary = args.bald
    immutable_binary = work / "ld"
    assert original_binary != immutable_binary, "snapshot path must differ from input binary"
    shutil.copy2(original_binary, immutable_binary)
    args.bald = immutable_binary
    dependencies = ORACLE.run(["readelf", "-d", args.bald]).stdout
    assert "libctf" not in dependencies, "native linker has direct libctf dependency"
    oracle = ORACLE.Oracle()
    api = GRAPHS.Api()
    ilp32_shim = model1_shim(work)
    shim = ORACLE.denial_shim(work, "gcc")
    commands, passed, failed, skipped, tools = [], [], [], [], {}
    report = {
        "binary": str(args.bald), "original_binary": str(original_binary), "binary_sha256": digest(args.bald),
        "passed": passed, "failed": failed, "skipped": skipped, "tools": tools,
        "comparison": "GNU libctf semantic comparison; native subprocess dlopen/dlmopen denial; BE ELF class assertions",
        "ilp32_reference": "GNU libctf public API with explicit model1, embedded into GNU-linked ELF. A separate test-only worker intercepts GNU ctf_create and calls public ctf_setmodel(ILP32), so internally created children also receive model1. GNU ld2.44 otherwise changes pointer-dependent aggregate layouts; original GNU ld outputs are retained as .gnu.default-model.o. Native subprocesses use only the libctf-denial shim.",
        "large_members": "Independent GNU API dictionary with size2^32+4 and value member bit offset2^35, encoded BE by swapping fixed-width numeric words. This avoids GCC14's truncated giant-struct CTF and GNU2.44's compact-header/long-member iterator defect; raw compiler giant-struct fixture is retained separately.",
        "gnu_model_negative_controls": [], "gcc_size_negative_controls": [],
    }
    targets = (
        ("s390x-be64", "s390x-linux-gnu", "elf64_s390", 64, [], args.s390_root),
        ("ppc-be64", "powerpc64-linux-gnu", "elf64ppc", 64, [], args.powerpc_root),
        ("ppc-be32", "powerpc64-linux-gnu", "elf32ppc", 32, ["-m32"], args.powerpc_root),
    )
    for name, triple, emulation, bits, flags, root in targets:
        paths = {kind: tool(root, triple, kind) for kind in ("gcc", "ld", "objcopy", "ar")}
        if not all(paths.values()):
            missing = f"{name}: missing tools {paths}"
            if not args.allow_missing:
                raise AssertionError(missing)
            skipped.append(missing)
            continue
        environment = dict(os.environ, BALD_CACHE="0")
        if root:
            libraries = root / "usr/lib/x86_64-linux-gnu"
            environment["LD_LIBRARY_PATH"] = str(libraries) + ":" + environment.get("LD_LIBRARY_PATH", "")
        native_environment = {**environment, "LD_PRELOAD": str(shim)}
        guard = ORACLE.run([sys.executable, "-c", "import ctypes; ctypes.CDLL('libctf.so.0')"], env=native_environment, check=False)
        assert guard.returncode == 98, "libctf denial shim positive control failed"
        directory = work / name
        directory.mkdir(exist_ok=True)
        tools[name] = {"paths": paths, "flags": flags, "gcc": ORACLE.run([paths["gcc"], "--version"], env=environment).stdout.splitlines()[0], "ld": ORACLE.run([paths["ld"], "--version"], env=environment).stdout.splitlines()[0]}

        def run(argv, native=False):
            commands.append([str(arg) for arg in argv])
            return ORACLE.run(argv, env=native_environment if native else environment)

        sources = {key: value for key, value in ORACLE.SOURCES.items() if key != "storage_edges"}
        sources.update(EXTRA_SOURCES)
        for stem, source in sources.items():
            path = directory / f"{stem}.c"
            path.write_text(source)
            obj = path.with_suffix(".o")
            run([paths["gcc"], *flags, "-gctf", "-O0", "-fPIC", "-ffunction-sections", "-fdata-sections", "-c", path, "-o", obj])
            assert_elf(obj, bits)
        obj = lambda stem: str(directory / f"{stem}.o")
        compiler_large = [json.loads(shape) for shape in oracle.facts(obj("long_members"))["descriptions"]]
        compiler_large = next(shape for shape in compiler_large if shape[:2] == [6, "long_members"])
        actual_storage = 536870912 + (16 if bits == 64 else 8)
        report["gcc_size_negative_controls"].append({"target": name, "compiler_asserted_storage": actual_storage, "gcc_ctf_declared_size": compiler_large[2], "compiler_ctf_truncation_detected": compiler_large[2] != actual_storage})

        # Compress the real BE compiler section, rather than constructing a
        # self-consistent native fixture. Header fields remain big endian.
        raw = directory / "compressed.ctf"
        run([paths["objcopy"], "--dump-section", f".ctf={raw}", obj("all")])
        data = bytearray(raw.read_bytes())
        assert data[:3] == b"\xdf\xf2\x04"
        assert not data[3] & 1
        payload = bytes(data[52:])
        assert len(payload) == sum(struct.unpack_from(">II", data, 44))
        data[3] |= 1
        raw.write_bytes(data[:52] + zlib.compress(payload))
        run([paths["objcopy"], "--update-section", f".ctf={raw}", obj("all"), obj("compressed")])
        large_raw = directory / "long-members.checked.ctf"
        large_raw.write_bytes(large_member_dictionary(api, 1 if bits == 32 else 2))
        empty = directory / "empty.o"
        run([paths["gcc"], *flags, "-x", "assembler", "-c", "/dev/null", "-o", empty])
        run([paths["objcopy"], "--add-section", f".ctf={large_raw}", empty, obj("long_members_checked")])

        def case(stem, arguments, native_arguments=None, selected=None, inputs=None):
            key = f"{name}/{stem}"
            reference = directory / f"{stem}.gnu.o"
            candidate = directory / f"{stem}.native.o"
            reference.unlink(missing_ok=True)
            candidate.unlink(missing_ok=True)
            try:
                run([paths["ld"], "-m", emulation, *arguments, "-o", reference])
                run([args.bald, "-m", emulation, *(native_arguments or arguments), "-o", candidate], native=True)
                if bits == 32:
                    # GNU ld2.44 uses host LP64 while copying ILP32 pointer
                    # members. Set the model through GNU's public API before
                    # linking, preserving a fully independent reference.
                    default_reference = directory / f"{stem}.gnu.default-model.o"
                    shutil.copy2(reference, default_reference)
                    model_inputs = inputs or selected or [Path(argument) for argument in arguments if str(argument).endswith(".o")]
                    assert model_inputs, f"no selected inputs for correct-model reference {stem}"
                    reference_ctf = directory / f"{stem}.gnu.model1.ctf"
                    model1_reference(model_inputs, reference_ctf, ilp32_shim, environment)
                    run([paths["objcopy"], "--update-section", f".ctf={reference_ctf}", default_reference, reference])
                assert_elf(reference, bits)
                assert_elf(candidate, bits)
                candidate_ctf = directory / f"{stem}.native.ctf"
                run([paths["objcopy"], "--dump-section", f".ctf={candidate_ctf}", candidate])
                assert_ctf_dictionaries_be(candidate_ctf.read_bytes())
                proof = None
                if selected:
                    proof = directory / f"{stem}.source-proof.o"
                    run([paths["ld"], "-m", emulation, "-r", "--ctf-variables", *selected, "-o", proof])
                    if bits == 32:
                        proof_ctf = directory / f"{stem}.source-proof.model1.ctf"
                        model1_reference(selected, proof_ctf, ilp32_shim, environment)
                        run([paths["objcopy"], "--update-section", f".ctf={proof_ctf}", proof])
                ORACLE.compare(oracle, reference, candidate, directory / stem, source_proof=proof)
                passed.append(key)
                print(f"PASS {key}", flush=True)
            except Exception as error:
                failed.append({"case": key, "error": str(error)})
                print(f"FAIL {key}: {error}", flush=True)
            return reference, candidate

        case("all-kinds", ["-r", obj("all")])
        case("wide-bitfields", ["-r", obj("wide_bits")])
        case("long-members", ["-r", obj("long_members_checked"), obj("shared_a")])
        case("dedup", ["-r", obj("shared_a"), obj("shared_b")])
        if bits == 32:
            def shared_size(path):
                return next(json.loads(shape)[2] for shape in oracle.facts(path)["descriptions"] if json.loads(shape)[:2] == [6, "shared"])
            original_size = shared_size(obj("shared_a"))
            unconfigured_size = shared_size(directory / "dedup.gnu.default-model.o")
            reference_size = shared_size(directory / "dedup.gnu.o")
            native_size = shared_size(directory / "dedup.native.o")
            assert original_size == reference_size == native_size == 12
            report["gnu_model_negative_controls"].append({"target": name, "compiler_input_size": original_size, "unconfigured_gnu_size": unconfigured_size, "explicit_model_gnu_size": reference_size, "native_size": native_size, "gnu_model_layout_corruption_detected": unconfigured_size != original_size})
        case("conflicts", ["-r", obj("conflict_a"), obj("conflict_b")])
        case("forward-complete", ["-r", obj("forward"), obj("complete")])
        case("complete-forward", ["-r", obj("complete"), obj("forward")])
        case("compressed", ["-r", obj("compressed"), obj("shared_b")])
        groups = [obj(stem) for stem in ("all", "shared_a", "shared_b", "conflict_a", "conflict_b", "forward", "complete", "wide_bits")]
        reference, candidate = case("combined", ["-r", *groups])
        if reference.exists() and candidate.exists():
            re_reference, re_candidate = case("relink", ["-r", reference], ["-r", candidate])
            case("relink-new-input", ["-r", reference, obj("dead")], ["-r", candidate, obj("dead")])
            if re_reference.exists() and re_candidate.exists():
                case("relink-twice", ["-r", re_reference], ["-r", re_candidate])
        archive = directory / "types.a"
        run([paths["ar"], "rcs", archive, obj("all"), obj("dead")])
        case("archive-extraction", ["-r", "-u", "entry", archive], inputs=[obj("all")])
        case("archive-whole", ["-r", "--whole-archive", archive, "--no-whole-archive", obj("shared_a")], inputs=[obj("all"), obj("dead"), obj("shared_a")])
        case("shared", ["-shared", *groups], selected=groups)
        case("executable", ["-e", "_start", obj("start"), *groups], selected=[obj("start"), *groups])
        case("gc", ["--gc-sections", "-e", "_start", obj("start"), obj("all"), obj("dead")], selected=[obj("start"), obj("all"), obj("dead")])
    (work / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
    (work / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"BE CTF: {len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped; artifacts {work}")
    return bool(failed) or not passed


if __name__ == "__main__":
    if sys.argv[1:2] == ["--gnu-ilp32-reference"]:
        assert len(sys.argv) >= 4, "oracle worker needs output and at least one input"
        GRAPHS.Api().link_files([Path(path) for path in sys.argv[3:]], Path(sys.argv[2]), model=1)
    else:
        sys.exit(main())
