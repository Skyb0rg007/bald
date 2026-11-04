#!/usr/bin/env python3
"""Independent exact GNU CTF oracle regression tests (no Rust implementation)."""

import importlib.util
import json
from pathlib import Path
import random
import struct
import tempfile
import unittest
import zlib

spec = importlib.util.spec_from_file_location("native_ctf_oracle", Path(__file__).with_name("test-native-ctf.py"))
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


def slow_partition(nodes):
    """Simple whole-graph fixed point, independent of the worklist oracle."""
    colors = [0] * len(nodes)
    while True:
        keys = [(shape, tuple(None if ref is None else colors[ref] for ref in refs)) for shape, refs in nodes]
        colors_by_key = {}
        refined = [colors_by_key.setdefault(key, len(colors_by_key)) for key in keys]
        if refined == colors:
            return refined
        colors = refined


def chain(depth, terminal, reverse=False):
    nodes = [(terminal, [])]
    nodes.extend(("pointer", [node]) for node in range(depth))
    if reverse:
        nodes = [(shape, [len(nodes) - 1 - ref for ref in refs]) for shape, refs in reversed(nodes)]
    return nodes


def ctf_chain(depth, reverse=False):
    """Independent format fixture: type IDs reversed in the equivalent file."""
    nodes = chain(depth, "int", reverse)
    records = bytearray()
    for index, (shape, refs) in enumerate(nodes):
        root = shape == "int" or index == (0 if reverse else len(nodes) - 1)
        info = ((1 if shape == "int" else 3) << 26) | (int(root) << 25)
        records.extend(struct.pack("<III", 1 if shape == "int" else 0, info, 4 if shape == "int" else refs[0] + 1))
        if shape == "int":
            records.extend(struct.pack("<I", 0x01000020))
    return struct.pack("<HBB12I", 0xdff2, 4, 2, *([0] * 10), len(records), 5) + records + b"\0int\0"


def ctf_enum_slice(offset, bits):
    strings = b"\0enum\0A\0B\0"
    records = struct.pack("<III", 1, (8 << 26) | (1 << 25) | 2, 4)
    records += struct.pack("<IiIi", 6, 1, 8, 3)
    records += struct.pack("<IIIIHH", 0, (14 << 26) | (1 << 25), 2, 1, offset, bits)
    return struct.pack("<HBB12I", 0xdff2, 4, 2, *([0] * 10), len(records), len(strings)) + records + strings


def ctf_archive(dictionary, model):
    member = struct.pack("<Q", len(dictionary) + 8) + dictionary
    member += bytes((-len(member)) % 8)
    return struct.pack("<5Q", 0x8b47f2a4d7623eeb, model, 1, 56 + len(member), 56) + bytes(16) + member + b".ctf\0"


def elf_ctf(payload, elf32, compressed=False):
    header_size, section_size = (52, 40) if elf32 else (64, 64)
    ident = b"\x7fELF" + bytes([1 if elf32 else 2, 1, 1]) + bytes(9)
    if compressed:
        compression = struct.pack("<III", 1, len(payload), 1) if elf32 else struct.pack("<IIQQ", 1, 0, len(payload), 1)
        payload = compression + zlib.compress(payload)
    names = b"\0.ctf\0.shstrtab\0"
    names_start = header_size + len(payload)
    section_start = (names_start + len(names) + 7) & ~7
    common = [1, 3 if elf32 else 62, 1, 0, 0, section_start, 0, header_size, 0, 0, section_size, 3, 2]
    header = struct.pack("<16sHHIIIIIHHHHHH" if elf32 else "<16sHHIQQQIHHHHHH", ident, *common)
    section = lambda fields: struct.pack("<10I" if elf32 else "<IIQQQQIIQQ", *fields)
    rows = section([0] * 10)
    rows += section([1, 1, 0x800 if compressed else 0, 0, header_size, len(payload), 0, 0, 1, 0])
    rows += section([6, 3, 0, 0, names_start, len(names), 0, 0, 1, 0])
    return header + payload + names + bytes(section_start - names_start - len(names)) + rows


class ExactOracleTests(unittest.TestCase):
    def test_random_graphs_match_independent_whole_graph_fixed_point(self):
        rng = random.Random(20261103)
        for trial in range(1200):
            size = rng.randrange(1, 65)
            nodes = [(f"shape:{rng.randrange(4)}", [rng.choice([None, *range(size)]) for _ in range(rng.randrange(4))]) for _ in range(size)]
            self.assertEqual(oracle.exact_partition(nodes), slow_partition(nodes), trial)

    def test_deep_difference_propagates_beyond_64_unfoldings(self):
        depth = 20000
        left, right = chain(depth, "signed int"), chain(depth, "unsigned int")
        classes = oracle.exact_partition(left + [(shape, [len(left) + ref for ref in refs]) for shape, refs in right])
        self.assertNotEqual(classes[depth], classes[len(left) + depth])
        self.assertEqual(len(set(classes)), len(left) + len(right))

    def test_delayed_root_binding_mutation_old_64_rounds_cannot_detect(self):
        depth = 256
        left, right = chain(depth, "signed int"), chain(depth, "unsigned int")
        nodes = left + [(shape, [len(left) + ref for ref in refs]) for shape, refs in right]
        signed, unsigned = depth, len(left) + depth
        colors = [0] * len(nodes)
        for _ in range(64):
            intern = {}
            colors = [intern.setdefault((shape, tuple(colors[ref] for ref in refs)), len(intern)) for shape, refs in nodes]
        self.assertEqual(colors[signed], colors[unsigned], "control must reproduce the old oracle blind spot")
        expected = {"nodes": nodes, "roots": [(index == signed, index) for index in range(len(nodes))], "bindings": [("objects", "head", signed)]}
        actual = {"nodes": nodes, "roots": [(index == unsigned, index) for index in range(len(nodes))], "bindings": [("objects", "head", unsigned)]}
        reference, candidate = oracle.joint_facts([expected, actual])
        self.assertEqual(reference["types"], candidate["types"])
        self.assertEqual(reference["type_multiplicity"], candidate["type_multiplicity"])
        self.assertNotEqual(reference["roots"], candidate["roots"])
        self.assertNotEqual(reference["bindings"], candidate["bindings"])

    def test_directional_duplicate_counts_keep_shape_root_and_binding_checks(self):
        def graph(count, *, binding=True, root=True):
            return {"nodes": [("int", []) for _ in range(count)], "roots": [(root, index) for index in range(count)], "bindings": [("objects", "anchor", 0)] if binding and count else []}
        class MemoryOracle:
            def __init__(self, expected, actual):
                self.graphs = {"expected": expected, "actual": actual}
            def graph(self, path):
                return self.graphs[path]
        with tempfile.TemporaryDirectory(prefix="ctf-duplicate-policy-") as directory:
            output = Path(directory) / "counts"
            oracle.compare(MemoryOracle(graph(4), graph(1)), "expected", "actual", output)
            for bad in [graph(5), graph(0), graph(1, binding=False), graph(1, root=False)]:
                with self.assertRaises(AssertionError):
                    oracle.compare(MemoryOracle(graph(4), bad), "expected", "actual", output)

    def test_bisimilar_cycles_can_have_different_physical_lengths(self):
        nodes = [("pointer", [0])]
        nodes.extend(("pointer", [1 + ((index + 1) % 10000)]) for index in range(10000))
        self.assertEqual(set(oracle.exact_partition(nodes)), {0})

    def test_delayed_cyclic_difference_and_reference_slots(self):
        size = 512
        left = [("pointer", [(index + 1) % size]) for index in range(size)]
        left[-1] = ("signed pointer", [0])
        right = [("pointer", [size + ((index + 1) % size)]) for index in range(size)]
        right[-1] = ("unsigned pointer", [size])
        colors = oracle.exact_partition(left + right)
        self.assertNotEqual(colors[0], colors[size])
        colors = oracle.exact_partition([("int", []), ("float", []), ("function", [0, 1]), ("function", [1, 0])])
        self.assertNotEqual(colors[2], colors[3])

    def test_hash_collisions_do_not_establish_equality(self):
        class Collision(str):
            def __hash__(self):
                return 0
        colors = oracle.exact_partition([(Collision("int"), []), (Collision("float"), []), ("pointer", [0]), ("pointer", [1])])
        self.assertEqual(len(set(colors)), 4)

    def test_joint_graph_summaries_are_independent_of_type_order(self):
        left = {"nodes": chain(256, "int"), "roots": [(True, 256)], "bindings": [("objects", "head", 256)]}
        right = {"nodes": chain(256, "int", True), "roots": [(True, 0)], "bindings": [("objects", "head", 0)]}
        self.assertEqual(*oracle.joint_facts([left, right]))

    def test_plain_enum_uses_int_model_size_despite_nonconforming_wire_field(self):
        try:
            reader = oracle.Oracle()
        except oracle.Unavailable as error:
            self.skipTest(str(error))
        # CTF specifies enum storage as sizeof(int); GCC -fshort-enums can leave
        # a nonconforming small ctt_size. GNU's API correctly canonicalizes it.
        # Keep this distinct from real enum bitfields, represented by slices.
        with tempfile.TemporaryDirectory(prefix="ctf-enum-model-size-") as directory:
            work = Path(directory)
            paths = []
            for size in (2, 4):
                strings = b"\0enum\0A\0B\0"
                records = struct.pack("<III", 1, (8 << 26) | (1 << 25) | 2, size)
                records += struct.pack("<IiIi", 6, 1, 8, 3)
                path = work / f"enum-{size}.ctf"
                path.write_bytes(struct.pack("<HBB12I", 0xdff2, 4, 2, *([0] * 10), len(records), len(strings)) + records + strings)
                paths.append(path)
                shape = json.loads(reader.graph(path)["nodes"][0][0])
                self.assertEqual(shape, [8, "enum", 4, [["A", 1], ["B", 3]]])
            oracle.compare(reader, *paths, work / "canonical")

    def test_enum_slice_offset_and_width_are_observable(self):
        try:
            reader = oracle.Oracle()
        except oracle.Unavailable as error:
            self.skipTest(str(error))
        with tempfile.TemporaryDirectory(prefix="ctf-enum-slice-") as directory:
            work = Path(directory)
            baseline = work / "baseline.ctf"
            baseline.write_bytes(ctf_enum_slice(2, 9))
            graph = reader.graph(baseline)
            shape = json.loads(graph["nodes"][1][0])
            self.assertEqual(shape[3], [["A", 1], ["B", 3]])
            self.assertEqual(shape[-4:], [1, 2, 9, "slice"])
            self.assertEqual(graph["nodes"][1][1], [0])
            for offset, bits in [(2, 10), (3, 9)]:
                candidate = work / f"slice-{offset}-{bits}.ctf"
                candidate.write_bytes(ctf_enum_slice(offset, bits))
                with self.assertRaises(AssertionError):
                    oracle.compare(reader, baseline, candidate, work / "mutation")

    def test_pointer_width_distinguishes_identical_target_graphs(self):
        try:
            reader = oracle.Oracle()
        except oracle.Unavailable as error:
            self.skipTest(str(error))
        with tempfile.TemporaryDirectory(prefix="ctf-pointer-model-") as directory:
            work = Path(directory)
            ilp32, lp64 = work / "ilp32.ctf", work / "lp64.ctf"
            ilp32.write_bytes(ctf_archive(ctf_chain(1), 1))
            lp64.write_bytes(ctf_archive(ctf_chain(1), 2))
            left, right = reader.graph(ilp32), reader.graph(lp64)
            self.assertEqual(left["nodes"][0], right["nodes"][0])
            self.assertEqual(left["nodes"][1][1], right["nodes"][1][1])
            self.assertEqual(json.loads(left["nodes"][1][0]), [3, "", 4])
            self.assertEqual(json.loads(right["nodes"][1][0]), [3, "", 8])
            with self.assertRaises(AssertionError):
                oracle.compare(reader, ilp32, lp64, work / "mutation")

    def test_elf_model_inference_cannot_mask_contradictory_archives(self):
        try:
            reader = oracle.Oracle()
        except oracle.Unavailable as error:
            self.skipTest(str(error))
        with tempfile.TemporaryDirectory(prefix="ctf-elf-model-") as directory:
            work = Path(directory)
            raw = bytearray(ctf_chain(1))
            raw[3] |= 8  # GNU DYNSTR output can otherwise default to host LP64.
            for elf32, model, width in [(True, 1, 4), (False, 2, 8)]:
                raw_elf = work / f"raw-{model}.o"
                raw_elf.write_bytes(elf_ctf(bytes(raw), elf32))
                graph = reader.graph(raw_elf)
                self.assertEqual(json.loads(graph["nodes"][1][0]), [3, "", width])
                for compressed in [False, True]:
                    good = work / f"good-{model}-{compressed}.o"
                    good.write_bytes(elf_ctf(ctf_archive(bytes(raw), model), elf32, compressed))
                    self.assertEqual(oracle.elf_ctf_model(good), model)
                    bad = work / f"bad-{model}-{compressed}.o"
                    bad.write_bytes(elf_ctf(ctf_archive(bytes(raw), 3 - model), elf32, compressed))
                    with self.assertRaisesRegex(AssertionError, "contradicts ELF model"):
                        reader.graph(bad)

    def test_dictionary_scopes_retain_private_associations(self):
        try:
            reader = oracle.Oracle()
        except oracle.Unavailable as error:
            self.skipTest(str(error))
        fixture = Path(__file__).parent.parent / "crates/bald-ctf-read/tests/fixtures/gnu-conflicts.ctf"
        graph = reader.graph(fixture)
        scopes = graph["scopes"]
        self.assertEqual(len(scopes), 3)
        parents = [index for index, scope in enumerate(scopes) if scope["parent_name"] is None]
        self.assertEqual(len(parents), 1)
        parent = parents[0]
        private = {}
        for scope in scopes:
            if scope["parent_name"] is None:
                continue
            self.assertEqual(scope["parent"], parent)
            self.assertEqual(scope["parent_name"], scopes[parent]["name"])
            for category, name, node in scope["bindings"]:
                self.assertEqual(category, "objects")
                self.assertIn((True, node), scope["roots"])
                private[name] = (scope["cuname"], node)
        self.assertEqual(set(private), {"a", "b"})
        self.assertTrue(private["a"][0].endswith("a.c"))
        self.assertTrue(private["b"][0].endswith("b.c"))
        self.assertNotEqual(private["a"][1], private["b"][1])
        self.assertEqual([item for scope in scopes for item in scope["roots"]], graph["roots"])
        self.assertEqual([item for scope in scopes for item in scope["bindings"]], graph["bindings"])

    def test_deep_reordered_gnu_ctf_decodes_without_python_recursion(self):
        try:
            reader = oracle.Oracle()
        except oracle.Unavailable as error:
            self.skipTest(str(error))
        with tempfile.TemporaryDirectory(prefix="ctf-exact-oracle-") as directory:
            work = Path(directory)
            left, right = work / "ordered.ctf", work / "reordered.ctf"
            left.write_bytes(ctf_chain(4096))
            right.write_bytes(ctf_chain(4096, True))
            oracle.compare(reader, left, right, work / "deep")
            facts = json.loads((work / "deep.gnu.json").read_text())
            self.assertEqual(len(facts["types"]), 4097)


if __name__ == "__main__":
    unittest.main()
