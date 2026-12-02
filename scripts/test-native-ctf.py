#!/usr/bin/env python3
"""GNU differential tests for native CTF. Only this test oracle loads libctf.

uv run --script scripts/test-native-ctf.py --bald target/release/bald --work /tmp/ctf
--prepare-only --bench-dir DIR generates real GCC 20/100-object performance inputs.
No Python packages or libctf development headers are needed. Exit 77 means tools
are unavailable. Artifacts and complete commands are retained in --work.
The reference is GNU libctf 2.44: BALD_REFERENCE_LIBCTF names it, else the
system libctf is used (Ubuntu 24.04's 2.42 links non-root-visible types as
root-visible; scripts/build-gnu-ld.sh builds 2.44).

The native linker intentionally retains valid metadata from selected CTF inputs,
including bindings GNU omits from final outputs. Types and roots must match
GNU exactly. Native multiplicity may be lower when it deduplicates GNU copies,
but must never add equivalent copies. GNU bindings must all survive; additional bindings must
match an independent GNU -r --ctf-variables merge of the explicitly selected
original object inputs. Only exact variable duplicates of object/function
bindings are normalized away. A variable-only fixture checks real preservation.
"""

import argparse
from collections import Counter, defaultdict, deque
import ctypes as C
import ctypes.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib


class Unavailable(Exception):
    pass


def run(argv, *, env=None, check=True, timeout=60):
    argv = [str(arg) for arg in argv]
    result = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=timeout)
    if check and result.returncode:
        raise AssertionError(f"{argv!r}\nexit {result.returncode}\n{result.stdout}{result.stderr}")
    return result


class Encoding(C.Structure):
    _fields_ = [("format", C.c_uint32), ("offset", C.c_uint32), ("bits", C.c_uint32)]


class Array(C.Structure):
    _fields_ = [("element", C.c_ulong), ("index", C.c_ulong), ("count", C.c_uint32)]


class Function(C.Structure):
    _fields_ = [("returns", C.c_ulong), ("argc", C.c_uint32), ("flags", C.c_uint32)]


def elf_ctf_model(path):
    """Infer raw-dictionary model from its containing ELF, independently of GNU.

    Raw CTF has no model field. GNU defaults to the caller's LP64 model for
    some ELF32 DYNSTR outputs lacking a dynamic symbol table. Archive models,
    however, are explicit metadata: validate them before any model override.
    """
    with Path(path).open("rb") as stream:
        header = stream.read(64)
        if header[:4] != b"\x7fELF":
            return None
        assert header[4] in (1, 2) and header[5] in (1, 2), "invalid oracle ELF identification"
        elf32, endian = header[4] == 1, "<" if header[5] == 1 else ">"
        model = 1 if elf32 else 2
        shoff = struct.unpack_from(endian + ("I" if elf32 else "Q"), header, 32 if elf32 else 40)[0]
        stride, count, names_index = struct.unpack_from(endian + "HHH", header, 46 if elf32 else 58)
        assert stride >= (40 if elf32 else 64), "invalid oracle ELF section stride"
        stream.seek(shoff)
        first = stream.read(stride)
        if count == 0:
            count = struct.unpack_from(endian + ("I" if elf32 else "Q"), first, 20 if elf32 else 32)[0]
        if names_index == 0xffff:
            names_index = struct.unpack_from(endian + "I", first, 24 if elf32 else 40)[0]
        assert 0 <= names_index < count <= 1000000, "invalid oracle ELF section count"
        stream.seek(shoff)
        sections = stream.read(stride * count)
        assert len(sections) == stride * count, "truncated oracle ELF sections"
        def section(index):
            row = memoryview(sections)[index * stride:(index + 1) * stride]
            offset, size = struct.unpack_from(endian + ("II" if elf32 else "QQ"), row, 16 if elf32 else 24)
            return row, offset, size
        _, offset, size = section(names_index)
        stream.seek(offset)
        names = stream.read(size)
        for index in range(count):
            row, offset, size = section(index)
            name = struct.unpack_from(endian + "I", row)[0]
            end = names.find(b"\0", name)
            assert end != -1, "unterminated oracle ELF section name"
            if names[name:end] != b".ctf":
                continue
            stream.seek(offset)
            prefix = stream.read(min(size, 40))
            flags = struct.unpack_from(endian + ("I" if elf32 else "Q"), row, 8)[0]
            if flags & 0x800:  # SHF_COMPRESSED wraps the CTF dictionary/archive.
                compression = struct.unpack_from(endian + "I", prefix)[0]
                assert compression == 1, "oracle model guard requires zlib ELF compression"
                compression_header = 12 if elf32 else 24
                stream.seek(offset + compression_header)
                prefix = zlib.decompressobj().decompress(stream.read(size - compression_header), 40)
            if prefix[:8] == struct.pack("<Q", 0x8b47f2a4d7623eeb):
                encoded = struct.unpack_from("<Q", prefix, 8)[0]
                assert encoded in (0, model), f"CTF archive model {encoded} contradicts ELF model {model} in {path}"
            return model
        raise AssertionError(f"missing CTF section in oracle ELF input {path}")


def gnu_libctf():
    """The GNU libctf the oracles load: BALD_REFERENCE_LIBCTF, else the system's."""
    name = os.environ.get("BALD_REFERENCE_LIBCTF") or ctypes.util.find_library("ctf")
    if not name:
        raise Unavailable("GNU libctf is required for the test oracle")
    return name


class Oracle:
    """Use GNU's public API, including parent imports and hidden types.

    Decoding is iterative and parent references are canonicalized through GNU.
    Comparisons refine the disjoint union of all input graphs to an exact stable
    partition. No hash equality, fixed unfolding depth, or recursive traversal
    determines equivalence. IDs and dictionary placement are immaterial.
    """

    def __init__(self):
        self.lib = C.CDLL(gnu_libctf())
        ptr, ulong, integer, string = C.c_void_p, C.c_ulong, C.c_int, C.c_char_p
        nextp, namep = C.POINTER(ptr), C.POINTER(string)
        signatures = {
            "open": (ptr, [string, string, C.POINTER(integer)]),
            "close": (None, [ptr]), "dict_close": (None, [ptr]),
            "archive_next": (ptr, [ptr, nextp, namep, integer, C.POINTER(integer)]),
            "type_next": (ulong, [ptr, nextp, C.POINTER(integer), integer]),
            "parent_dict": (ptr, [ptr]), "type_isparent": (integer, [ptr, ulong]),
            "cuname": (string, [ptr]), "parent_name": (string, [ptr]),
            "setmodel": (integer, [ptr, integer]),
            "type_name_raw": (string, [ptr, ulong]),
            "type_kind": (integer, [ptr, ulong]),
            "type_kind_forwarded": (integer, [ptr, ulong]),
            "type_size": (C.c_ssize_t, [ptr, ulong]),
            "type_reference": (ulong, [ptr, ulong]),
            "type_encoding": (integer, [ptr, ulong, C.POINTER(Encoding)]),
            "array_info": (integer, [ptr, ulong, C.POINTER(Array)]),
            "func_type_info": (integer, [ptr, ulong, C.POINTER(Function)]),
            "func_type_args": (integer, [ptr, ulong, C.c_uint32, C.POINTER(ulong)]),
            "member_next": (C.c_ssize_t, [ptr, ulong, nextp, namep, C.POINTER(ulong), integer]),
            "enum_next": (string, [ptr, ulong, nextp, C.POINTER(integer)]),
            "variable_next": (ulong, [ptr, nextp, namep]),
            "symbol_next": (ulong, [ptr, nextp, namep, integer]),
            "errno": (integer, [ptr]), "errmsg": (string, [integer]),
        }
        for name, (result, arguments) in signatures.items():
            try:
                function = getattr(self.lib, "ctf_" + name)
            except AttributeError as error:
                raise Unavailable(f"GNU libctf lacks ctf_{name}") from error
            function.restype, function.argtypes = result, arguments
            setattr(self, name, function)
        self.bad_id = C.c_ulong(-1).value

    def checked(self, result, dictionary):
        if result < 0:
            raise AssertionError(self.errmsg(self.errno(dictionary)).decode())
        return result

    def iteration_end(self, dictionary=None, error=None):
        number = error if error is not None else self.errno(dictionary)
        message = self.errmsg(number)
        assert message == b"End of iteration.", f"GNU oracle iteration failed: {message!r}"

    def facts(self, path):
        """JSON summary; class numbers are local to this standalone graph.

        Use compare() for equality between files: it assigns shared class IDs
        from their disjoint union, including any selected-input source proof.
        """
        return joint_facts([self.graph(path)])[0]

    def graph(self, path):
        model = elf_ctf_model(path)
        error = C.c_int()
        archive = self.open(os.fsencode(path), None, C.byref(error))
        if not archive:
            raise AssertionError(f"GNU cannot open {path}: {self.errmsg(error.value)!r}")
        dictionaries, scopes, scope_parents = [], [], []
        # Canonicalizing inherited references avoids replicating the complete
        # shared parent graph once for every archive child. All GNU dictionary
        # handles remain live until the iterative decode queue is exhausted.
        nodes, roots, bindings, indexes, pending = [], [], [], {}, deque()

        def node(dictionary, identifier):
            if identifier == 0:
                return None
            if identifier == self.bad_id:
                raise AssertionError("invalid CTF reference")
            parent = self.parent_dict(dictionary)
            while parent and self.type_isparent(dictionary, identifier):
                dictionary = parent
                parent = self.parent_dict(dictionary)
            key = (dictionary, identifier)
            if key not in indexes:
                indexes[key] = len(nodes)
                nodes.append(None)
                pending.append((dictionary, identifier, indexes[key]))
            return indexes[key]

        def decode(dictionary, identifier):
            kind = self.checked(self.type_kind(dictionary, identifier), dictionary)
            rawname = self.type_name_raw(dictionary, identifier) or b""
            shape = [kind, rawname.decode("utf8", "surrogateescape")]
            refs = []
            if kind in (1, 2):
                encoding = Encoding()
                self.checked(self.type_encoding(dictionary, identifier, C.byref(encoding)), dictionary)
                shape += [self.type_size(dictionary, identifier), encoding.format, encoding.offset, encoding.bits]
                # GNU resolves a CTF slice's kind to its scalar base. Preserve
                # the slice/reference distinction and base type in the graph.
                base = self.type_reference(dictionary, identifier)
                if base != self.bad_id:
                    shape.append("slice")
                    refs.append(node(dictionary, base))
            elif kind in (3, 10, 11, 12, 13):
                if kind == 3:
                    shape.append(self.checked(self.type_size(dictionary, identifier), dictionary))
                refs.append(node(dictionary, self.type_reference(dictionary, identifier)))
            elif kind == 4:
                array = Array()
                self.checked(self.array_info(dictionary, identifier, C.byref(array)), dictionary)
                shape.append(array.count)
                refs += [node(dictionary, array.element), node(dictionary, array.index)]
            elif kind == 5:
                info = Function()
                self.checked(self.func_type_info(dictionary, identifier, C.byref(info)), dictionary)
                args = (C.c_ulong * info.argc)()
                self.checked(self.func_type_args(dictionary, identifier, info.argc, args), dictionary)
                shape.append(info.flags)
                refs = [node(dictionary, info.returns)] + [node(dictionary, arg) for arg in args]
            elif kind in (6, 7):
                shape.append(self.type_size(dictionary, identifier))
                members, iterator = [], C.c_void_p()
                while True:
                    name, member = C.c_char_p(), C.c_ulong()
                    offset = self.member_next(dictionary, identifier, C.byref(iterator), C.byref(name), C.byref(member), 0)
                    if offset < 0:
                        self.iteration_end(dictionary)
                        break
                    members.append([(name.value or b"").decode("utf8", "surrogateescape"), offset])
                    refs.append(node(dictionary, member.value))
                shape.append(members)
            elif kind == 8:
                values, iterator = [], C.c_void_p()
                while True:
                    value = C.c_int()
                    name = self.enum_next(dictionary, identifier, C.byref(iterator), C.byref(value))
                    if name is None:
                        self.iteration_end(dictionary)
                        break
                    values.append([name.decode("utf8", "surrogateescape"), value.value])
                shape += [self.type_size(dictionary, identifier), sorted(values)]
                base = self.type_reference(dictionary, identifier)
                if base != self.bad_id:
                    encoding = Encoding()
                    self.checked(self.type_encoding(dictionary, identifier, C.byref(encoding)), dictionary)
                    shape += [encoding.format, encoding.offset, encoding.bits, "slice"]
                    refs.append(node(dictionary, base))
            elif kind == 9:
                shape.append(self.type_kind_forwarded(dictionary, identifier))
            elif kind != 0:
                raise AssertionError(f"unhandled GNU CTF kind {kind}")
            return (json.dumps(shape, sort_keys=True, separators=(",", ":")), refs)

        try:
            iterator = C.c_void_p()
            while True:
                name = C.c_char_p()
                dictionary = self.archive_next(archive, C.byref(iterator), C.byref(name), 0, C.byref(error))
                if not dictionary:
                    self.iteration_end(error=error.value)
                    break
                dictionaries.append(dictionary)
                if model is not None:
                    # Parent-first ordering also covers GNU handles imported
                    # before the archive iterator yields their physical entry.
                    lineage, ancestor = [], dictionary
                    while ancestor:
                        lineage.append(ancestor)
                        ancestor = self.parent_dict(ancestor)
                    for ancestor in reversed(lineage):
                        self.checked(self.setmodel(ancestor, model), ancestor)
                parent_name = self.parent_name(dictionary)
                scope = {
                    "name": (name.value or b"").decode("utf8", "surrogateescape"),
                    "cuname": (self.cuname(dictionary) or b"").decode("utf8", "surrogateescape"),
                    "parent_name": None if parent_name is None else parent_name.decode("utf8", "surrogateescape"),
                    "parent": None,
                    "roots": [],
                    "bindings": [],
                }
                scopes.append(scope)
                scope_parents.append(self.parent_dict(dictionary))
                types = C.c_void_p()
                while True:
                    root = C.c_int()
                    identifier = self.type_next(dictionary, C.byref(types), C.byref(root), 1)
                    if identifier == self.bad_id:
                        self.iteration_end(dictionary)
                        break
                    key = node(dictionary, identifier)
                    roots.append((bool(root.value), key))
                    scope["roots"].append((bool(root.value), key))
                for category in ("variables", "objects", "functions"):
                    binding_iterator = C.c_void_p()
                    while True:
                        binding_name = C.c_char_p()
                        arguments = [dictionary, C.byref(binding_iterator), C.byref(binding_name)]
                        if category == "variables":
                            identifier = self.variable_next(*arguments)
                        else:
                            identifier = self.symbol_next(*arguments, int(category == "functions"))
                        if identifier == self.bad_id:
                            self.iteration_end(dictionary)
                            break
                        binding = (category, (binding_name.value or b"").decode("utf8", "surrogateescape"), node(dictionary, identifier))
                        bindings.append(binding)
                        scope["bindings"].append(binding)
            while pending:
                dictionary, identifier, index = pending.popleft()
                nodes[index] = decode(dictionary, identifier)
            by_dictionary = {dictionary: index for index, dictionary in enumerate(dictionaries)}
            for scope, parent_dictionary in zip(scopes, scope_parents):
                if parent_dictionary in by_dictionary:
                    scope["parent"] = by_dictionary[parent_dictionary]
                elif scope["parent_name"] is not None:
                    candidates = [index for index, candidate in enumerate(scopes) if candidate["name"] == scope["parent_name"] and candidate["parent_name"] is None]
                    if len(candidates) == 1:
                        scope["parent"] = candidates[0]
            return {"nodes": nodes, "roots": roots, "bindings": bindings, "scopes": scopes}
        finally:
            for dictionary in dictionaries:
                self.dict_close(dictionary)
            self.close(archive)


def exact_partition(nodes):
    """Textbook labeled-transition partition refinement, independently in sets.

    Shapes are full JSON strings compared for equality. Slot numbers label
    edges; void slots are part of the initial shape. Each splitter divides
    predecessor blocks, with a smaller-side worklist for O(E log V) edge visits.
    Python sets express intersections and differences directly; this oracle
    neither imports nor reproduces the native Rust partition implementation.
    """
    seeds = {}
    blocks, classes = [], []
    incoming = [[] for _ in nodes]
    for source, (shape, refs) in enumerate(nodes):
        key = (shape, tuple(target is None for target in refs))
        block = seeds.get(key)
        if block is None:
            block = len(blocks)
            seeds[key] = block
            blocks.append(set())
        blocks[block].add(source)
        classes.append(block)
        for slot, target in enumerate(refs):
            if target is not None:
                assert 0 <= target < len(nodes), "oracle graph reference out of range"
                incoming[target].append((slot, source))
    queue, scheduled = deque(range(len(blocks))), set(range(len(blocks)))
    while queue:
        splitter = queue.popleft()
        scheduled.remove(splitter)
        by_slot = defaultdict(set)
        for target in blocks[splitter]:
            for slot, source in incoming[target]:
                by_slot[slot].add(source)
        for sources in by_slot.values():
            affected = defaultdict(set)
            for source in sources:
                affected[classes[source]].add(source)
            for block, intersection in affected.items():
                if len(intersection) == len(blocks[block]):
                    continue
                fresh = len(blocks)
                blocks[block].difference_update(intersection)
                blocks.append(intersection)
                for source in intersection:
                    classes[source] = fresh
                choice = fresh if block in scheduled or len(intersection) <= len(blocks[block]) else block
                if choice not in scheduled:
                    scheduled.add(choice)
                    queue.append(choice)
    # First occurrence numbering is deterministic for this joint graph. Shared
    # class IDs allow exact summaries to be compared across different files.
    canonical = {}
    return [canonical.setdefault(block, len(canonical)) for block in classes]


def joint_facts(graphs):
    """Assign exact shared equivalence IDs to independently decoded graphs."""
    nodes, bases = [], []
    for graph in graphs:
        base = len(nodes)
        bases.append(base)
        nodes.extend((shape, [None if ref is None else base + ref for ref in refs]) for shape, refs in graph["nodes"])
    classes = exact_partition(nodes)
    facts = []
    for graph, base in zip(graphs, bases):
        identity = lambda node: "void" if node is None else f"class:{classes[base + node]}"
        facts.append({
            "types": sorted({identity(node) for node in range(len(graph["nodes"]))}),
            "roots": sorted({identity(node) for root, node in graph["roots"] if root}),
            "type_multiplicity": sorted(Counter(identity(node) for _, node in graph["roots"]).items()),
            "bindings": sorted({(category, name, identity(node)) for category, name, node in graph["bindings"]}),
            "descriptions": sorted({shape for shape, _ in graph["nodes"]}),
        })
    return facts


SOURCES = {
    "all": r"""
typedef const volatile unsigned long cv_ulong;
enum shade { RED = -7, GREEN = 3, BLUE = 99 };
union number { long integer; double floating; char bytes[8]; };
struct beta;
struct alpha { struct beta *peer; struct alpha *next; int value; };
struct beta { struct alpha *peer; union number value; };
typedef int (*callback)(const char *restrict, unsigned, ...);
struct packet { unsigned a:3; signed b:9; unsigned :2; unsigned c:18;
    cv_ulong *qual; enum shade shade; union number values[3]; callback call;
    struct alpha graph; float real; long double wide; _Bool flag; };
struct packet packet;
struct beta beta;
int variadic(const char *restrict format, unsigned count, ...) { return count; }
int (*function_pointer)(const char *restrict, unsigned, ...) = variadic;
int entry(void) { return packet.a + beta.value.integer; }
""",
    "shared_a": r"""
struct shared { int first; long second; struct shared *next; };
struct shared shared_a;
int shared_one(struct shared *s) { return s->first; }
""",
    "shared_b": r"""
struct shared { int first; long second; struct shared *next; };
struct shared shared_b;
int shared_two(struct shared *s) { return s->second; }
""",
    "conflict_a": r"""
struct clash { int a; }; enum collision { SAME = -1, ONLY_A = 17 };
struct clash clash_a; enum collision enum_a;
static int local_value;
static int local_function(int value) { return value + local_value; }
int conflict_one(void) { return local_function(clash_a.a); }
""",
    "conflict_b": r"""
struct clash { long b; double extra; }; enum collision { SAME = 9, ONLY_B = 42 };
struct clash clash_b; enum collision enum_b;
static double local_value;
static double local_function(double value) { return value + local_value; }
double conflict_two(void) { return local_function(clash_b.extra); }
""",
    "forward": "struct completed; struct completed *opaque; int forward_fn(void) { return opaque != 0; }\n",
    "complete": "struct completed { long payload; struct completed *next; }; struct completed complete;\n",
    "dead": "struct discarded { int dead; }; struct discarded dead; int unused(void) { return dead.dead; }\n",
    "start": "extern int entry(void); void _start(void) { volatile int result = entry(); (void)result; for (;;) {} }\n",
    "enum_edges": r"""
enum tiny { TINY_ZERO = 0, TINY_MAX = 127 };
enum negative { NEGATIVE_MIN = -128, NEGATIVE_ZERO = 0 };
enum medium { MEDIUM_MAX = 65535 };
enum large { LARGE_MIN = -2147483647 - 1, LARGE_MAX = 2147483647 };
enum unsigned_large { UNSIGNED_MAX = 0xffffffffU };
enum __attribute__((packed)) packed { PACKED_A = 1, PACKED_B = 2 };
struct enum_edges { enum tiny tiny; enum negative negative; enum medium medium;
 enum large large; enum unsigned_large unsigned_large; enum packed packed; };
struct enum_edges enum_edges;
""",
    "storage_edges": r"""
struct wide_bits { unsigned long long full:64; unsigned tail:1;
 signed long long signed_bits:63; unsigned long long last:1; __int128 wide; };
struct huge { char prefix[8200]; unsigned last:3; long value; };
union huge_union { char large[9000]; long double wide; };
struct wide_bits wide_bits; struct huge huge; union huge_union huge_union;
struct flexible { unsigned count; char bytes[]; }; struct flexible flexible;
struct empty { }; struct empty empty;
struct anonymous { union { int signed_value; unsigned raw; };
 struct { char x; long y; } inner; }; struct anonymous anonymous;
struct zero_width { unsigned first:1; unsigned :0; unsigned second:1; };
struct zero_width zero_width;
_Complex float complex_float; _Complex double complex_double;
_Complex long double complex_long_double; unsigned __int128 unsigned_wide;
""",
}


def compile_sources(work, cc):
    for name, source in SOURCES.items():
        path = work / f"{name}.c"
        path.write_text(source)
        run([cc, "-gctf", "-O0", "-fPIC", "-fno-common", "-ffunction-sections", "-fdata-sections", "-c", path, "-o", work / f"{name}.o"])


def normalize_redundant_variables(facts):
    # Variable sections overlap symbol tables. A variable is redundant only
    # when BOTH its name and complete graph signature match a symbol binding.
    symbols = {(name, signature) for category, name, signature in facts["bindings"] if category != "variables"}
    return {**facts, "bindings": [binding for binding in facts["bindings"] if binding[0] != "variables" or (binding[1], binding[2]) not in symbols]}


def compare(oracle, reference, candidate, output, source_proof=None):
    paths = [reference, candidate] + ([] if source_proof is None else [source_proof])
    facts = joint_facts([oracle.graph(path) for path in paths])
    expected, actual = facts[:2]
    output.with_suffix(".gnu.raw.json").write_text(json.dumps(expected, indent=2) + "\n")
    output.with_suffix(".native.raw.json").write_text(json.dumps(actual, indent=2) + "\n")
    expected, actual = normalize_redundant_variables(expected), normalize_redundant_variables(actual)
    if source_proof is not None:
        proof = normalize_redundant_variables(facts[2])
        output.with_suffix(".source-proof.json").write_text(json.dumps(proof, indent=2) + "\n")
        expected_bindings = set(expected["bindings"])
        retained = set(actual["bindings"]) - expected_bindings
        unproven = retained - set(proof["bindings"])
        output.with_suffix(".retained.json").write_text(json.dumps(sorted(retained), indent=2) + "\n")
        assert not unproven, f"unproven native bindings for {output.name}: {sorted(unproven)}"
        # This removes only individually proven retained bindings. Missing GNU
        # bindings remain absent and fail the exact comparison below.
        actual["bindings"] = [binding for binding in actual["bindings"] if binding not in retained]
    # GNU sometimes retains several exactly equivalent orphan function types.
    # Stronger native deduplication is valid; introducing extra equivalent copies
    # is not. Types/root/binding sets still compare exactly below. Raw summaries
    # retain the original counts, while this comparison normalizes only proven
    # reductions within the same exact joint-graph equivalence class.
    expected_counts, actual_counts = dict(expected["type_multiplicity"]), dict(actual["type_multiplicity"])
    extra_copies = {key: (count, expected_counts.get(key, 0)) for key, count in actual_counts.items() if count > expected_counts.get(key, 0)}
    assert not extra_copies, f"native retained extra duplicate types for {output.name}: {extra_copies}"
    reductions = {key: (count, expected_counts[key]) for key, count in actual_counts.items() if 1 <= count < expected_counts[key]}
    output.with_suffix(".deduplicated.json").write_text(json.dumps(reductions, indent=2) + "\n")
    actual["type_multiplicity"] = [(key, expected_counts[key]) for key, count in actual["type_multiplicity"] if count >= 1]
    output.with_suffix(".gnu.json").write_text(json.dumps(expected, indent=2) + "\n")
    output.with_suffix(".native.json").write_text(json.dumps(actual, indent=2) + "\n")
    if actual != expected:
        differences = {}
        for key in expected:
            missing = sorted(set(map(str, expected[key])) - set(map(str, actual[key])))
            extra = sorted(set(map(str, actual[key])) - set(map(str, expected[key])))
            if missing or extra:
                differences[key] = {"missing": missing[:12], "extra": extra[:12]}
        raise AssertionError(f"CTF semantic difference for {output.name}:\n{json.dumps(differences, indent=2)}")


def compressed_fixture(work, objcopy):
    raw = work / "uncompressed.ctf"
    run([objcopy, "--dump-section", f".ctf={raw}", work / "all.o"])
    data = bytearray(raw.read_bytes())
    endian = "<" if data[:2] == b"\xf2\xdf" else ">"
    version = data[2]
    if version != 4:
        raise Unavailable(f"GCC CTF version {version} unsupported in compression fixture")
    # v4 uses a 52-byte header; CTF_F_COMPRESS applies to its payload.
    if data[3] & 1:
        payload = zlib.decompress(data[52:])
    else:
        payload = data[52:]
    assert struct.unpack_from(endian + "I", data, 48)[0] > 0
    data[3] |= 1
    raw.write_bytes(data[:52] + zlib.compress(payload))
    run([objcopy, "--update-section", f".ctf={raw}", work / "all.o", work / "compressed.o"])


def variable_only_fixture(work, objcopy):
    """Add a genuine variable record whose name has no ELF symbol counterpart."""
    raw = work / "variable-only.ctf"
    run([objcopy, "--dump-section", f".ctf={raw}", work / "all.o"])
    data = bytearray(raw.read_bytes())
    endian = "<" if data[:2] == b"\xf2\xdf" else ">"
    assert data[2] == 4 and not data[3] & 1
    varoff, typeoff, stroff, strlen = struct.unpack_from(endian + "IIII", data, 36)
    assert typeoff - varoff >= 8 and len(data) == 52 + stroff + strlen
    struct.pack_into(endian + "I", data, 52 + varoff, strlen)
    name = b"ctf_only_variable\0"
    data += name
    struct.pack_into(endian + "I", data, 48, strlen + len(name))
    raw.write_bytes(data)
    run([objcopy, "--update-section", f".ctf={raw}", work / "all.o", work / "variable_only.o"])


def check_retention_guard(args, work, oracle):
    """Prove extra-binding allowance cannot admit unselected input metadata."""
    source, obj = work / "unselected.c", work / "unselected.o"
    source.write_text("int unselected_variable;\n")
    run([args.cc, "-gctf", "-c", source, "-o", obj])
    expected, polluted = work / "all-kinds.gnu.o", work / "oracle-polluted.o"
    run([args.reference, "-r", work / "all.o", obj, "-o", polluted])
    try:
        compare(oracle, expected, polluted, work / "oracle-unselected", source_proof=expected)
    except AssertionError as error:
        assert "unproven native bindings" in str(error), str(error)
        assert "unselected_variable" in str(error), str(error)
    else:
        raise AssertionError("source-proof guard admitted an unselected variable")
    print("PASS retention proof rejects metadata from unselected input", flush=True)


def denial_shim(work, cc):
    path = work / "deny-libctf.c"
    path.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <string.h>
#include <unistd.h>
static void reject_libctf(const char *name) {
  if (name && strstr(name, "libctf")) {
    const char message[] = "native CTF attempted to dlopen libctf\n";
    write(2, message, sizeof(message) - 1); _exit(98);
  }
}
void *dlopen(const char *name, int flags) {
  static void *(*next)(const char *, int);
  reject_libctf(name);
  if (!next) next = dlsym(RTLD_NEXT, "dlopen");
  return next(name, flags);
}
void *dlmopen(Lmid_t namespace, const char *name, int flags) {
  static void *(*next)(Lmid_t, const char *, int);
  reject_libctf(name);
  if (!next) next = dlsym(RTLD_NEXT, "dlmopen");
  return next(namespace, name, flags);
}
''')
    shared = work / "deny-libctf.so"
    run([cc, "-shared", "-fPIC", path, "-ldl", "-o", shared])
    return shared


def check_oracle_mutations(work, oracle, cc):
    """Prove that comparing GNU with itself cannot make the suite vacuous."""
    original = SOURCES["all"]
    expected = oracle.facts(work / "all.o")
    descriptions = [json.loads(shape) for shape in expected["descriptions"]]
    assert {shape[0] for shape in descriptions} == {1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13}
    assert {3, 9, 18}.issubset({shape[5] for shape in descriptions if shape[0] == 1})
    assert any(shape[0] == 5 and shape[-1] == 1 for shape in descriptions), "missing variadic function fixture"
    assert any(binding[1] == "packet" for binding in expected["bindings"])
    mutations = {
        "member-offset": original.replace("int value;", "long padding; int value;"),
        "enum-value": original.replace("GREEN = 3", "GREEN = 4"),
        "array-bound": original.replace("values[3]", "values[4]"),
        "bitfield-width": original.replace("unsigned a:3", "unsigned a:4"),
        "function-argument": original.replace("unsigned count", "unsigned long count").replace("unsigned,", "unsigned long,"),
        "qualifier": original.replace("const volatile unsigned long", "volatile unsigned long"),
    }
    for name, source in mutations.items():
        path = work / f"oracle-{name}.c"
        path.write_text(source)
        obj = path.with_suffix(".o")
        run([cc, "-gctf", "-O0", "-c", path, "-o", obj])
        actual = oracle.facts(obj)
        assert actual != expected, f"oracle missed intentional {name} mutation"
    print(f"PASS oracle detects {len(mutations)} semantic mutations", flush=True)


def candidate_driver(args):
    if args.bald == args.reference:
        return [args.bald]
    return [args.bald, "-flavor", "ld.bfd"]


def malformed_cases(args, work, native_env):
    raw = work / "valid-for-mutation.ctf"
    run([args.objcopy, "--dump-section", f".ctf={raw}", work / "all.o"])
    valid = raw.read_bytes()
    mutations = {f"truncate-{size}": valid[:size] for size in (1, 2, 3, 4, 12, 35, 51, 52, len(valid) - 1)}
    bad = bytearray(valid)
    bad[2] = 255
    mutations["unknown-version"] = bytes(bad)
    bad = bytearray(valid)
    bad[36:40] = b"\xff\xff\xff\xff"  # variable-section offset exceeds file size
    mutations["invalid-offset"] = bytes(bad)
    bad = bytearray(valid)
    bad[3] |= 1
    mutations["invalid-zlib"] = bytes(bad[:52]) + b"not a zlib stream"
    failures = []
    for name, data in mutations.items():
        raw.write_bytes(data)
        obj, output = work / f"malformed-{name}.o", work / f"malformed-{name}.out.o"
        run([args.objcopy, "--update-section", f".ctf={raw}", work / "all.o", obj])
        try:
            result = run([*candidate_driver(args), "-r", obj, "-o", output], env=native_env, check=False, timeout=5)
            assert result.returncode > 0, f"malformed CTF must reject without signal: exit {result.returncode}"
            assert "panicked at" not in result.stderr, result.stderr
            assert "attempted to dlopen" not in result.stderr, result.stderr
        except (AssertionError, subprocess.TimeoutExpired) as error:
            failures.append({"name": f"malformed-{name}", "error": str(error)})
    if not failures:
        print(f"PASS safely rejects {len(mutations)} malformed/truncated CTF sections", flush=True)
    return failures


def prepare_bench(directory, cc):
    directory.mkdir(parents=True, exist_ok=True)
    objects = {True: [], False: []}
    for index in range(100):
        # Real GCC types with shared recursive graphs and unique leaf structs.
        source = directory / f"unit-{index:03}.c"
        source.write_text(f"""
struct common {{ long value; struct common *next; }};
enum state {{ READY = 3, BUSY = 17, DONE = 99 }};
struct unit_{index} {{ struct common common; double data[16]; enum state state; }};
struct unit_{index} global_{index};
long function_{index}(struct common *node, long n) {{
  return node ? node->value + n + global_{index}.state : n;
}}
""")
        for ctf in (True, False):
            obj = directory / (f"unit-{index:03}" + ("-ctf.o" if ctf else "-plain.o"))
            run([cc, "-gctf" if ctf else "-g0", "-O2", "-fPIC", "-c", source, "-o", obj])
            objects[ctf].append(str(obj))
    manifest = {"compiler": run([cc, "--version"]).stdout.splitlines()[0], "cases": []}
    for count in (20, 100):
        for ctf in (True, False):
            name = f"gcc-{count}-{'ctf' if ctf else 'plain'}"
            arguments = ["-r", *objects[ctf][:count], "-o", str(directory / f"{name}.out.o")]
            (directory / f"{name}.rsp").write_text("\n".join(arguments) + "\n")
            manifest["cases"].append({"name": name, "args": arguments, "input_bytes": sum(Path(obj).stat().st_size for obj in objects[ctf][:count])})
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def suite(args, work, oracle):
    # Keep the independent oracle's own regressions in the ordinary Cargo
    # integration path, rather than relying on a manually remembered command.
    run([sys.executable, Path(__file__).with_name("test-native-ctf-oracle.py")])
    print("PASS 14 exact-oracle regression tests", flush=True)
    probe = run([args.cc, "-gctf", "-c", "-x", "c", "/dev/null", "-o", work / "probe.o"], check=False)
    if probe.returncode:
        raise Unavailable(f"GCC -gctf is unavailable: {probe.stderr}")
    compile_sources(work, args.cc)
    run([args.cc, "-gctf", "-fshort-enums", "-c", work / "enum_edges.c", "-o", work / "short_enums.o"])
    check_oracle_mutations(work, oracle, args.cc)
    compressed_fixture(work, args.objcopy)
    variable_only_fixture(work, args.objcopy)
    variable_facts = oracle.facts(work / "variable_only.o")
    assert any(category == "variables" and name == "ctf_only_variable" for category, name, _ in variable_facts["bindings"])
    assert not any(category != "variables" and name == "ctf_only_variable" for category, name, _ in variable_facts["bindings"])
    shim = denial_shim(work, args.cc)
    # GNU links merge CTF; ELF links default to LLD's behaviour, which keeps it as is.
    native_env = {**os.environ, "BALD_CACHE": "0", "LD_PRELOAD": str(shim)}
    guard_probe = run([sys.executable, "-c", "import ctypes; ctypes.CDLL('libctf.so.0')"], env=native_env, check=False)
    assert guard_probe.returncode == 98, "test libctf loading guard did not intercept dlopen"
    # Denying dlopen alone would miss an ELF DT_NEEDED dependency.
    dependencies = run(["readelf", "-d", args.bald]).stdout
    if args.oracle_self_test:
        native_env.pop("LD_PRELOAD")
        args.bald = args.reference
    else:
        assert "libctf" not in dependencies, "native linker has a direct libctf dependency"
    commands, passed, failed = [], [], []

    def case(name, arguments, native_arguments=None, selected_inputs=None, reference_linker=None):
        reference, candidate = work / f"{name}.gnu.o", work / f"{name}.native.o"
        # Reusing --work after a failed link must never relink a stale output.
        reference.unlink(missing_ok=True)
        candidate.unlink(missing_ok=True)
        command = [reference_linker or args.reference, *arguments, "-o", reference]
        commands.append(command)
        run(command)
        source_proof = None
        if selected_inputs is not None:
            # Explicit selected-object lists exclude unextracted archive members.
            # A GNU relocatable merge supplies exact linked graph signatures,
            # including forward completion and normalized function names.
            source_proof = work / f"{name}.source-proof.o"
            command = [reference_linker or args.reference, "--ctf-variables", "-r", *selected_inputs, "-o", source_proof]
            commands.append(command)
            run(command)
        command = [*candidate_driver(args), *(native_arguments or arguments), "-o", candidate]
        commands.append(command)
        try:
            run(command, env=native_env)
            compare(oracle, reference, candidate, work / name, source_proof)
            passed.append(name)
            print(f"PASS {name}", flush=True)
        except (AssertionError, subprocess.TimeoutExpired) as error:
            failed.append({"name": name, "error": str(error)})
            print(f"FAIL {name}: {error}", flush=True)
        return reference, candidate

    obj = lambda name: str(work / f"{name}.o")
    groups = ["all", "shared_a", "shared_b", "conflict_a", "conflict_b", "forward", "complete"]
    case("all-kinds", ["-r", obj("all")])
    check_retention_guard(args, work, oracle)
    variable_native_args = None if args.oracle_self_test else ["-r", obj("variable_only")]
    case("variable-only", ["--ctf-variables", "-r", obj("variable_only")], variable_native_args)
    case("enum-storage", ["-r", obj("enum_edges")])
    case("short-enums", ["-r", obj("short_enums")])
    case("large-storage", ["-r", obj("storage_edges")])
    case("dedup", ["-r", obj("shared_a"), obj("shared_b")])
    case("conflicts", ["-r", obj("conflict_a"), obj("conflict_b")])
    case("forward-only", ["-r", obj("forward")])
    case("forward-complete", ["-r", obj("forward"), obj("complete")])
    case("complete-forward", ["-r", obj("complete"), obj("forward")])
    case("conflicts-reversed", ["-r", obj("conflict_b"), obj("conflict_a")])
    reference, candidate = case("combined", ["-r", *map(obj, groups)])
    if candidate.exists():
        ref_relink, native_relink = case("relink", ["-r", str(reference)], ["-r", str(candidate)])
        if native_relink.exists():
            case("relink-twice", ["-r", str(ref_relink)], ["-r", str(native_relink)])
        case("relink-new-input", ["-r", str(reference), obj("dead")], ["-r", str(candidate), obj("dead")])
    case("compressed", ["-r", obj("compressed"), obj("shared_b")])
    case("executable", ["-e", "_start", obj("start"), *map(obj, groups)], selected_inputs=[obj("start"), *map(obj, groups)])
    case("shared", ["-shared", *map(obj, groups)], selected_inputs=list(map(obj, groups)))
    case("gc", ["--gc-sections", "-e", "_start", obj("start"), obj("all"), obj("dead")], selected_inputs=[obj("start"), obj("all"), obj("dead")])
    archive = work / "types.a"
    run([args.ar, "rcs", archive, obj("all"), obj("dead")])
    case("archive-extraction", ["-e", "_start", obj("start"), str(archive)], selected_inputs=[obj("start"), obj("all")])
    case("archive-relocatable", ["-r", "-u", "entry", str(archive)])
    case("archive-whole", ["-r", "--whole-archive", str(archive), "--no-whole-archive", obj("shared_a")])
    # GCC -m32 needs no multilib runtime for compiling or relocatable links.
    probe = run([args.cc, "-m32", "-gctf", "-c", work / "all.c", "-o", work / "ilp32.o"], check=False)
    if probe.returncode == 0:
        case("ilp32", ["-m", "elf_i386", "-r", obj("ilp32")])
    else:
        print("SKIP ilp32: GCC -m32 unavailable", flush=True)
    for compiler, emulation in (("s390x-linux-gnu-gcc", "elf64_s390"), ("powerpc-linux-gnu-gcc", "elf32ppc"), ("powerpc64-linux-gnu-gcc", "elf64ppc")):
        if not shutil.which(compiler):
            print(f"SKIP {emulation}: {compiler} unavailable", flush=True)
            continue
        cross = work / f"{emulation}.o"
        probe = run([compiler, "-gctf", "-c", work / "all.c", "-o", cross], check=False)
        if probe.returncode:
            print(f"SKIP {emulation}: compiler does not support -gctf", flush=True)
            continue
        # The host GNU linker need not implement a cross target's emulation.
        # Use the matching compiler toolchain's linker for that oracle case.
        reference_linker = shutil.which(compiler[:-3] + "ld")
        if not reference_linker:
            print(f"SKIP {emulation}: matching GNU cross linker unavailable", flush=True)
            continue
        case(emulation, ["-m", emulation, "-r", str(cross)], reference_linker=reference_linker)
    if not args.oracle_self_test:
        malformed_failures = malformed_cases(args, work, native_env)
        failed.extend(malformed_failures)
        if not malformed_failures:
            passed.append("malformed-and-truncated")
    (work / "commands.json").write_text(json.dumps(commands, indent=2, default=str) + "\n")
    report = {"passed": passed, "failed": failed, "reference": args.reference, "bald": args.bald}
    (work / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    return not failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", default="target/release/bald")
    parser.add_argument("--reference", default=os.environ.get("BALD_REFERENCE_GNU_LD", shutil.which("ld.bfd") or "ld"))
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--objcopy", default="objcopy")
    parser.add_argument("--ar", default="ar")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--bench-dir", type=Path)
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--oracle-self-test", action="store_true", help="validate the oracle and corpus using independent GNU links")
    args = parser.parse_args()
    if args.oracle_self_test:
        args.bald = args.reference
    for tool in (args.cc, args.reference, args.objcopy, args.ar):
        if not shutil.which(tool):
            raise Unavailable(f"missing tool: {tool}")
    if args.bench_dir:
        prepare_bench(args.bench_dir.resolve(), args.cc)
    if args.prepare_only:
        return 0
    args.bald = str(Path(args.bald).resolve())
    if not Path(args.bald).is_file():
        raise Unavailable(f"missing Bald binary: {args.bald}")
    work = args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix="bald-native-ctf-"))
    work.mkdir(parents=True, exist_ok=True)
    print(f"CTF artifacts: {work}", flush=True)
    return 0 if suite(args, work, Oracle()) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Unavailable as error:
        print(f"SKIP: {error}", file=sys.stderr)
        sys.exit(77)
