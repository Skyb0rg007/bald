#!/usr/bin/env python3
"""Independent CTF constructor/link differentials against GNU's public API.

Unlike the compiler corpus this creates CTF types directly, including hidden
roots, unknown types and storage/bit encodings uncommon in GCC output. Production
Bald still runs with libctf loads denied. Run from the repository root:
  python3 scripts/test-native-ctf-graphs.py --bald target/release/bald --seeds 128
Only Python's standard library and installed GNU tools/libctf are used.
"""
import argparse
import copy
from collections import Counter
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import signal
import struct
import sys
import tempfile
import zlib

spec = importlib.util.spec_from_file_location("native_ctf_oracle", Path(__file__).with_name("test-native-ctf.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


class Api:
    def __init__(self):
        self.lib = C.CDLL(base.gnu_libctf())
        self.libc = C.CDLL(None)
        self.libc.free.argtypes = [C.c_void_p]
        ptr, string, word, integer = C.c_void_p, C.c_char_p, C.c_ulong, C.c_int
        p = C.POINTER
        methods = {
            "create": (ptr, [p(integer)]), "dict_close": (None, [ptr]),
            "type_reference": (word, [ptr, word]),
            "cuname": (string, [ptr]),
            "setmodel": (integer, [ptr, integer]), "cuname_set": (integer, [ptr, string]),
            "add_integer": (word, [ptr, C.c_uint32, string, p(base.Encoding)]),
            "add_float": (word, [ptr, C.c_uint32, string, p(base.Encoding)]),
            "add_struct_sized": (word, [ptr, C.c_uint32, string, C.c_size_t]),
            "add_union_sized": (word, [ptr, C.c_uint32, string, C.c_size_t]),
            "add_enum": (word, [ptr, C.c_uint32, string]),
            "add_enum_encoded": (word, [ptr, C.c_uint32, string, p(base.Encoding)]),
            "add_unknown": (word, [ptr, C.c_uint32, string]),
            "add_forward": (word, [ptr, C.c_uint32, string, C.c_uint32]),
            "add_pointer": (word, [ptr, C.c_uint32, word]),
            "add_const": (word, [ptr, C.c_uint32, word]),
            "add_volatile": (word, [ptr, C.c_uint32, word]),
            "add_restrict": (word, [ptr, C.c_uint32, word]),
            "add_typedef": (word, [ptr, C.c_uint32, string, word]),
            "add_array": (word, [ptr, C.c_uint32, p(base.Array)]),
            "add_slice": (word, [ptr, C.c_uint32, word, p(base.Encoding)]),
            "add_function": (word, [ptr, C.c_uint32, p(base.Function), p(word)]),
            "add_member_offset": (integer, [ptr, word, string, word, word]),
            "add_enumerator": (integer, [ptr, word, string, integer]),
            "add_variable": (integer, [ptr, string, word]),
            "add_objt_sym": (integer, [ptr, string, word]),
            "add_func_sym": (integer, [ptr, string, word]),
            "update": (integer, [ptr]),
            "write_mem": (ptr, [ptr, p(C.c_size_t), C.c_size_t]),
            "link_add_ctf": (integer, [ptr, ptr, string]),
            "link": (integer, [ptr, integer]),
            "link_write": (ptr, [ptr, p(C.c_size_t), C.c_size_t]),
            "open": (ptr, [string, string, p(integer)]),
            "archive_next": (ptr, [ptr, p(ptr), p(string), integer, p(integer)]),
            "close": (None, [ptr]), "errno": (integer, [ptr]), "errmsg": (string, [integer]),
        }
        for name, (result, args) in methods.items():
            try:
                method = getattr(self.lib, "ctf_" + name)
            except AttributeError as error:
                raise base.Unavailable(f"GNU libctf lacks ctf_{name}") from error
            method.restype, method.argtypes = result, args
            setattr(self, name, method)
        self.bad_id = C.c_ulong(-1).value

    def new(self, model=2):
        error = C.c_int()
        result = self.create(C.byref(error))
        assert result, self.errmsg(error.value)
        self.ok(result, self.setmodel(result, model))
        return result

    def ok(self, dictionary, value):
        assert value not in (-1, self.bad_id), self.errmsg(self.errno(dictionary))
        return value

    def encode(self, dictionary, linked=False):
        length = C.c_size_t()
        result = (self.link_write if linked else self.write_mem)(dictionary, C.byref(length), C.c_size_t(-1))
        assert result, self.errmsg(self.errno(dictionary))
        try:
            return C.string_at(result, length.value)
        finally:
            self.libc.free(result)

    def link_files(self, paths, output, model=2):
        # Single raw dictionaries carry no data-model field. ILP32 callers
        # must embed such output in ELF32 before an independent readback.
        dictionary = self.new(model)
        try:
            for i, path in enumerate(paths):
                error = C.c_int()
                archive = self.open(os.fsencode(path), None, C.byref(error))
                assert archive, self.errmsg(error.value)
                # Raw standalone dictionaries have no stored model. Set every
                # input dictionary as well as the output before GNU merging.
                iterator = C.c_void_p()
                while True:
                    member_name = C.c_char_p()
                    member = self.archive_next(archive, C.byref(iterator), C.byref(member_name), 0, C.byref(error))
                    if not member:
                        assert self.errmsg(error.value) == b"End of iteration.", self.errmsg(error.value)
                        break
                    self.ok(member, self.setmodel(member, model))
                    self.dict_close(member)
                # A successful add transfers archive ownership to the linker.
                status = self.link_add_ctf(dictionary, archive, f"input-{i}".encode())
                if status:
                    self.close(archive)
                self.ok(dictionary, status)
            self.ok(dictionary, self.link(dictionary, 0x10))
            output.write_bytes(self.encode(dictionary, linked=True))
        finally:
            self.dict_close(dictionary)


def require_nonroot_linking(api, oracle, work):
    """Refuse a GNU libctf whose links make every type root-visible.

    Before binutils 2.44 ("libctf: fix linking of non-root-visible types"),
    ctf_link promoted non-root-visible inputs to root-visible. Bald keeps
    them non-root, so such a reference fails every exact comparison.
    """
    dictionary = api.new()
    try:
        signed = api.ok(dictionary, api.add_integer(dictionary, 1, b"int", C.byref(base.Encoding(1, 0, 32))))
        api.ok(dictionary, api.add_pointer(dictionary, 0, signed))
        raw = work / "nonroot-probe.ctf"
        raw.write_bytes(api.encode(dictionary))
    finally:
        api.dict_close(dictionary)
    linked = work / "nonroot-probe.linked.ctf"
    api.link_files([raw], linked)
    if all(root for root, _ in oracle.graph(linked)["roots"]):
        raise base.Unavailable(
            f"GNU libctf {base.gnu_libctf()} links non-root-visible types as root-visible "
            "(fixed in binutils 2.44); set BALD_REFERENCE_LIBCTF to 2.44's, from scripts/build-gnu-ld.sh")


def dictionary(api, seed, unit, mode, duplicate_cu=False):
    rng = random.Random(seed)
    fp = api.new()
    ids = []

    def add(name, *args):
        result = api.ok(fp, getattr(api, "add_" + name)(fp, *args))
        if name not in ("member_offset", "enumerator", "variable", "objt_sym", "func_sym"):
            ids.append(result)
        return result

    def text(name):
        return name.encode()

    try:
        api.ok(fp, api.cuname_set(fp, text("same-cu.c" if mode == 6 or duplicate_cu else f"unit-{unit}.c")))
        signed = add("integer", 1, b"int", C.byref(base.Encoding(1, 0, 32)))
        unsigned = add("integer", 1, b"unsigned int", C.byref(base.Encoding(0, 0, 32)))
        wide = add("integer", 1, b"unsigned long long", C.byref(base.Encoding(0, 0, 64)))
        floating = add("float", 1, b"double", C.byref(base.Encoding(2, 0, 64)))
        add("unknown", 0, b"unknown-member")
        # Every seed varies graph topology and values; units deliberately share
        # its base graph and disagree in the selected conflict dimensions.
        root = int(unit != 0 or seed % 2 == 0)
        count = 2 + rng.randrange(8)
        nodes = [add("struct_sized", root, text(f"node_{i}"), 64 + (8 if mode == 1 and unit else 0)) for i in range(count)]
        pointers = [add("pointer", 0, node) for node in nodes]
        for i, node in enumerate(nodes):
            target = rng.randrange(count)
            if mode == 5 and unit and i == count - 1:
                target = (target + 1) % count
            add("member_offset", node, b"next", pointers[target], 0)
            add("member_offset", node, b"value", floating if mode == 1 and unit else signed, 64)
            add("member_offset", node, b"back", pointers[(i + count - 1) % count], 128)
        union = add("union_sized", 1, b"payload", 8)
        add("member_offset", union, b"bits", wide, 0)
        add("member_offset", union, b"real", floating, 0)
        enumeration = add("enum", int(mode != 4 or unit != 0), b"color")
        for i in range(3 + rng.randrange(5)):
            add("enumerator", enumeration, text(f"COLOR_{i}"), (seed * 13 + i * 7 + (unit if mode == 4 else 0)) % 0x7fff)
        anonymous = add("struct_sized", 0, b"", 16)
        add("member_offset", anonymous, b"x", unsigned, 0)
        add("member_offset", anonymous, b"y", enumeration, 32)
        member = add("struct_sized", 1, b"anonymous_parent", 16)
        add("member_offset", member, b"", anonymous, 0)
        offset = rng.randrange(4)
        bits = 1 + rng.randrange(12)
        sliced = add("slice", 0, unsigned, C.byref(base.Encoding(0, offset, bits)))
        bitfield = add("struct_sized", 1, b"bitfields", 8)
        add("member_offset", bitfield, b"a", sliced, 0)
        qualifiers = pointers[0]
        for qualifier in ("const", "volatile", "restrict"):
            qualifiers = add(qualifier, 0, qualifiers)
        array = add("array", 0, C.byref(base.Array(qualifiers, unsigned, 1 + rng.randrange(16))))
        add("typedef", 1, text(f"array_{unit}"), array)
        fwd_name = b"future"
        target_kind = (6, 7, 8)[(seed // 8) % 3]
        if mode in (2, 3) and unit == 0:
            fwd = add("forward", 1, fwd_name, target_kind)
        elif target_kind == 8:
            fwd = add("enum", 1, fwd_name)
            add("enumerator", fwd, b"FUTURE_VALUE", 1 + (unit if mode == 3 else 0))
        else:
            fwd = add("struct_sized" if target_kind == 6 else "union_sized", 1, fwd_name,
                      8 + (8 if mode == 3 and unit == 2 else 0))
            add("member_offset", fwd, b"data", signed, 0)
        future_ptr = add("pointer", 0, fwd)
        argc = 1 + rng.randrange(4)
        args = (C.c_ulong * argc)(*([qualifiers, enumeration, future_ptr, union][:argc]))
        function = add("function", 1, C.byref(base.Function(signed, argc, seed % 2)), args)
        function_ptr = add("pointer", 0, function)
        add("typedef", 1, text(f"callback_{unit}"), function_ptr)
        # These wire lengths are independent of allocated process memory. They
        # force long size/member encodings without a multi-gigabyte ELF file.
        if seed % 16 == 0:
            huge = add("struct_sized", 1, b"large_record", (1 << 32) + 128)
            add("member_offset", huge, b"far", signed, (1 << 35) + 64)
            enormous_union = add("union_sized", 1, b"large_union", (1 << 32) + 16)
            add("member_offset", enormous_union, b"at_zero", signed, 0)
        if seed % 8 == 0:
            narrow_enum = add("enum_encoded", 1, b"byte_enum", C.byref(base.Encoding(0, 0, 8)))
            add("enumerator", api.type_reference(fp, narrow_enum), b"BYTE_LOW", 1)
            add("enumerator", api.type_reference(fp, narrow_enum), b"BYTE_HIGH", 255)
        # Names are independent of absent ELF symbols: these indexed CTF
        # records must survive the production merger and both GNU relinks.
        add("variable", text(f"graph_variable_{unit}"), nodes[0])
        add("objt_sym", text(f"graph_object_{unit}"), nodes[0])
        add("func_sym", text(f"graph_function_{unit}"), function)
        if mode in (1, 4, 5, 6):
            add("variable", b"same_name", nodes[0] if mode != 4 else enumeration)
        api.ok(fp, api.update(fp))
        return api.encode(fp)
    finally:
        api.dict_close(fp)



def union_graph(graphs):
    result = {"nodes": [], "roots": [], "bindings": []}
    for graph in graphs:
        offset = len(result["nodes"])
        result["nodes"].extend((shape, [None if ref is None else offset + ref for ref in refs]) for shape, refs in graph["nodes"])
        result["roots"].extend((root, offset + node) for root, node in graph["roots"])
        result["bindings"].extend((category, name, None if node is None else offset + node) for category, name, node in graph["bindings"])
    return result


def nominal_pointer_graphs(graphs):
    """Pointer/function referents cite conflicting struct/union tags by name.

    Keep all original concrete records for by-value references and physical
    visibility checks. Only pointer/function edges acquire forwards and copies
    of their intervening typedef/qualifier chain. This independently constructs
    the expected semantic graph before its exact source-ownership proof.
    """
    combined = union_graph(graphs)
    classes = base.exact_partition(combined["nodes"])
    candidates = {}
    for node, (shape, _) in enumerate(combined["nodes"]):
        parsed = json.loads(shape)
        if parsed[0] in (6, 7) and parsed[1] and parsed[-1] != "slice":
            candidates.setdefault(tuple(parsed[:2]), set()).add(classes[node])
    ambiguous = {tag for tag, identities in candidates.items() if len(identities) > 1}
    if not ambiguous:
        return graphs
    graphs = copy.deepcopy(graphs)
    for graph in graphs:
        count = len(graph["nodes"])
        graph["source_count"] = count
        visible = dict((node, root) for root, node in graph["roots"])
        cache, forwards = {}, {}
        for node, (shape, _) in enumerate(graph["nodes"]):
            parsed = json.loads(shape)
            if parsed[0] == 9:
                forwards.setdefault((parsed[2], parsed[1]), node)

        def append(shape, refs, root):
            node = len(graph["nodes"])
            graph["nodes"].append((shape, refs))
            graph["roots"].append((root, node))
            graph["scopes"][0]["roots"].append((root, node))
            return node

        def nominal(target):
            path = []
            while target is not None and target not in cache:
                shape, refs = graph["nodes"][target]
                parsed = json.loads(shape)
                if parsed[0] in (10, 11, 12, 13):
                    path.append(target)
                    target = refs[0]
                    continue
                tag = tuple(parsed[:2])
                replacement = target
                if tag in ambiguous:
                    if tag not in forwards:
                        forward = json.dumps([9, parsed[1], parsed[0]], separators=(",", ":"))
                        forwards[tag] = append(forward, [], True)
                    replacement = forwards[tag]
                cache[target] = replacement
                break
            replacement = cache.get(target, target)
            for node in reversed(path):
                shape, refs = graph["nodes"][node]
                replacement = (node if refs == [replacement] else
                               append(shape, [replacement], visible[node]))
                cache[node] = replacement
            return replacement

        for node in range(count):
            shape, refs = graph["nodes"][node]
            if json.loads(shape)[0] in (3, 5):
                graph["nodes"][node] = (shape, [nominal(ref) for ref in refs])
    # Replacing pointer edges can make intermediate recursive tags equivalent.
    # Coalesce their now-unambiguous forwards too; all concrete layouts and
    # by-value edges remain present. Source dictionaries used by this campaign
    # carry the matching concrete tag alongside every synthesized forward.
    while True:
        combined = union_graph(graphs)
        classes = base.exact_partition(combined["nodes"])
        candidates = {}
        for node, (shape, _) in enumerate(combined["nodes"]):
            parsed = json.loads(shape)
            if parsed[0] in (6, 7, 8) and parsed[1] and parsed[-1] != "slice":
                candidates.setdefault(tuple(parsed[:2]), set()).add(classes[node])
        unique = {tag for tag, identities in candidates.items() if len(identities) == 1}
        changed = False
        for graph in graphs:
            concrete = {}
            for node, (shape, _) in enumerate(graph["nodes"]):
                parsed = json.loads(shape)
                if tuple(parsed[:2]) in unique:
                    concrete.setdefault(tuple(parsed[:2]), node)
            aliases = {}
            for node, (shape, _) in enumerate(graph["nodes"]):
                parsed = json.loads(shape)
                if parsed[0] == 9 and (parsed[2], parsed[1]) in concrete:
                    aliases[node] = concrete[(parsed[2], parsed[1])]
            if not aliases:
                continue
            changed = True
            retained = {node: index for index, node in enumerate(node for node in range(len(graph["nodes"])) if node not in aliases)}
            def remap(node):
                return None if node is None else retained[aliases.get(node, node)]
            roots = {}
            for root, node in graph["roots"]:
                target = remap(node)
                roots[target] = roots.get(target, False) or root
            graph["nodes"] = [(shape, [remap(ref) for ref in refs]) for node, (shape, refs) in enumerate(graph["nodes"]) if node not in aliases]
            graph["roots"] = [(root, node) for node, root in roots.items()]
            graph["bindings"] = [(kind, name, remap(node)) for kind, name, node in graph["bindings"]]
            graph["scopes"][0]["roots"] = graph["roots"][:]
            graph["scopes"][0]["bindings"] = graph["bindings"][:]
        if not changed:
            break
    return graphs


def nominal_typedef_pair(source, a, b):
    shapes = [json.loads(source["nodes"][node][0]) for node in (a, b)]
    if any(shape[0] != 10 for shape in shapes):
        return False
    terminals = []
    for node in (a, b):
        while True:
            shape, refs = source["nodes"][node]
            parsed = json.loads(shape)
            if parsed[0] not in (10, 11, 12, 13) or refs[0] is None:
                terminals.append(parsed)
                break
            node = refs[0]
    a, b = terminals
    tag = lambda shape: (shape[2], shape[1]) if shape[0] == 9 else tuple(shape[:2])
    return (a[0] == 9 or b[0] == 9) and tag(a) == tag(b)


def source_closure_proof(api, oracle, originals, native, output, actual_graph=None, constructor_owners=True):
    """Exact ownership proof with nominal pointer/function citations.

    Concrete by-value graphs remain the source specification. Named tag
    conflicts give pointer/function referents forwards; exhaustive reachability
    still retains every concrete by-value dependent in its source child.
    Check complete graphs, bindings, visibility and physical multiplicities.
    """
    graphs = [oracle.graph(path) for path in originals]
    # GNU and native mergers canonicalize names on anonymous constructors.
    # GCC may place a function's symbol name in the type record itself.
    for graph in graphs:
        for node, (shape, refs) in enumerate(graph["nodes"]):
            parsed = json.loads(shape)
            if parsed[0] in (3, 4, 5, 11, 12, 13):
                parsed[1] = ""
                graph["nodes"][node] = (json.dumps(parsed, sort_keys=True, separators=(",", ":")), refs)
    graphs = nominal_pointer_graphs(graphs)
    source = union_graph(graphs)
    actual_graph = oracle.graph(native) if actual_graph is None else actual_graph
    expected, actual = [base.normalize_redundant_variables(facts) for facts in base.joint_facts([source, actual_graph])]
    for key in ("types", "roots", "bindings", "descriptions"):
        assert expected[key] == actual[key], f"source closure differs in {key}"
    combined = union_graph([source, actual_graph])
    classes = base.exact_partition(combined["nodes"])
    node_classes = classes[:len(source["nodes"])]
    representatives = {}
    for node, identity in enumerate(node_classes):
        representatives.setdefault(identity, node)
    namespace, enums = {}, []
    for identity, node in representatives.items():
        shape = json.loads(source["nodes"][node][0])
        kind, name = shape[:2]
        if name and kind != 9 and shape[-1] != "slice":
            space = kind if kind in (6, 7, 8) else 0
            namespace.setdefault((space, name), []).append(identity)
        if kind == 8 and shape[-1] != "slice":
            enums.append((identity, shape[3]))
    frequency, offset = Counter(), 0
    for graph in graphs:
        frequency.update(node_classes[offset + node] for node in range(graph.get("source_count", len(graph["nodes"]))))
        offset += len(graph["nodes"])
    private, claimed = set(), {}
    for name, identities in namespace.items():
        if name[0] == 0:
            winner = max(identities, key=frequency.__getitem__)
            private.update(identity for identity in identities if identity != winner
                           and not nominal_typedef_pair(source, representatives[winner], representatives[identity]))
        else:
            winner = identities[0]
            if len(identities) > 1:
                private.update(identities)
        claimed[name] = winner

    def propagate():
        while True:
            new = {identity for identity, node in representatives.items()
                   if any(ref is not None and node_classes[ref] in private for ref in source["nodes"][node][1])}
            if new <= private:
                return
            private.update(new)

    propagate()
    for identity, values in enums:
        if identity not in private:
            if any((0, name) in claimed and claimed[(0, name)] != identity for name, _ in values):
                private.add(identity)
            else:
                claimed.update(((0, name), identity) for name, _ in values)
    propagate()
    expected_counts = Counter({identity: 1 for identity in representatives if identity not in private})
    offset = 0
    for graph in graphs:
        expected_counts.update({node_classes[offset + node] for _, node in graph["roots"]} & private)
        offset += len(graph["nodes"])
    actual_counts = Counter(classes[len(source["nodes"]) + node] for _, node in actual_graph["roots"])
    assert expected_counts == actual_counts, f"source closure multiplicity differs: {expected_counts} != {actual_counts}"
    # Compare physical per-CU ownership as well as semantic graph equivalence.
    # Global sets alone would admit swapping a same-named conflicting binding
    # between two children. Full ordered reference signatures assign the common
    # classes; source scopes define their correct dictionary association.
    source_scopes = [graph["scopes"][0] for graph in graphs]
    def bindings(scope, offset):
        result = {(category, name, None if node is None else classes[offset + node])
                  for category, name, node in scope["bindings"]}
        symbols = {(name, node) for category, name, node in result if category != "variables"}
        return {binding for binding in result if binding[0] != "variables" or (binding[1], binding[2]) not in symbols}
    def roots(scope, offset):
        values = {}
        for root, node in scope["roots"]:
            identity = classes[offset + node]
            values[identity] = values.get(identity, False) or root
        return set(values.items())
    views, offset = {}, 0
    names = {}
    for scope, graph in zip(source_scopes, graphs):
        owner = (next(int(name.rsplit("_", 1)[1]) for category, name, _ in scope["bindings"] if category == "objects" and name.startswith("graph_object_"))
                 if constructor_owners else scope["cuname"])
        view = {"roots": roots(scope, offset), "bindings": bindings(scope, offset), "cuname": scope["cuname"]}
        views.setdefault(owner, []).append(view)
        for category, name, node in view["bindings"]:
            names.setdefault(name, set()).add((category == "functions", node))
        offset += len(graph["nodes"])
    conflicts = {name for name, shapes in names.items() if len(shapes) > 1}
    parent_roots, parent_bindings, expected_children = {}, set(), Counter()
    for owner, copies in views.items():
        for view in copies:
            view["private_roots"] = {(identity, root) for identity, root in view["roots"] if identity in private}
            view["private_bindings"] = {binding for binding in view["bindings"] if binding[2] in private or binding[1] in conflicts}
            if view["private_roots"] or view["private_bindings"]:
                expected_children[owner] += 1
            for identity, root in view["roots"]:
                if identity not in private:
                    parent_roots[identity] = parent_roots.get(identity, False) or root
            parent_bindings |= view["bindings"] - view["private_bindings"]
    actual_children = Counter()
    for scope in actual_graph["scopes"]:
        actual_roots = roots(scope, len(source["nodes"]))
        actual_bindings = bindings(scope, len(source["nodes"]))
        if scope["parent"] is None:
            assert actual_roots == set(parent_roots.items()), "parent physical roots/visibility differ"
            assert actual_bindings == parent_bindings, "parent physical binding ownership differs"
            continue
        owners = ({int(name.rsplit("_", 1)[1]) for category, name, _ in scope["bindings"] if category == "objects" and name.startswith("graph_object_")}
                  if constructor_owners else {scope["cuname"]})
        if constructor_owners and not owners and scope["cuname"].startswith("unit-"):
            owners.add(int(scope["cuname"].split("-", 1)[1].split(".", 1)[0]))
        assert len(owners) == 1, f"output child has no unique source owner: {scope['name']}"
        owner = owners.pop()
        view = views[owner][0]
        assert scope["cuname"] == view["cuname"], f"CU identity changed for source {owner}"
        assert actual_roots == view["private_roots"], f"child physical roots/visibility differ for source {owner}"
        assert actual_bindings == view["private_bindings"], f"CU binding association differs for source {owner}"
        actual_children[owner] += 1
    assert actual_children == expected_children, f"CU child multiplicity differs: {actual_children} != {expected_children}"
    output.with_suffix(".source-closure.json").write_text(json.dumps({
        "originals": list(map(str, originals)), "native": str(native),
        "type_classes": len(expected["types"]), "private_classes": len(private),
        "physical_types": sum(actual_counts.values()), "bindings": len(actual["bindings"]),
        "checks": ["exact complete graph with nominal pointer/function references", "concrete by-value source closure",
                   "global root visibility", "per-child root visibility", "exact namespace-dependent type multiplicity",
                   "most frequent ordinary definition, first on ties", "first shared enumerator claimant",
                   "all variable/object/function bindings"],
    }, indent=2) + "\n")


def check_source_controls(api, oracle, originals, native, output):
    graph = oracle.graph(native)
    controls = {}
    changed = copy.deepcopy(graph)
    for index, (shape, refs) in enumerate(changed["nodes"]):
        parsed = json.loads(shape)
        if parsed[0] == 6 and parsed[1].startswith("node_"):
            parsed[-1][0][1] += 8
            changed["nodes"][index] = (json.dumps(parsed, sort_keys=True, separators=(",", ":")), refs)
            controls["member-offset"] = changed
            break
    changed = copy.deepcopy(graph)
    for index, (shape, refs) in enumerate(changed["nodes"]):
        if json.loads(shape)[0] == 3:
            scalar = next(i for i, (candidate, _) in enumerate(changed["nodes"]) if json.loads(candidate)[:2] == [1, "int"])
            changed["nodes"][index] = (shape, [scalar])
            controls["concrete-reference"] = changed
            break
    changed = copy.deepcopy(graph)
    targets = []
    for scope in changed["scopes"]:
        for index, (category, name, node) in enumerate(scope["bindings"]):
            if category == "variables" and name == "same_name":
                targets.append((scope, index, node))
    assert len(targets) >= 2
    left, right = targets[:2]
    left[0]["bindings"][left[1]] = ("variables", "same_name", right[2])
    right[0]["bindings"][right[1]] = ("variables", "same_name", left[2])
    controls["swap-conflicting-CU-bindings"] = changed
    for name, mutated in controls.items():
        try:
            source_closure_proof(api, oracle, originals, native, output.with_name("guard-" + name), mutated)
        except AssertionError as error:
            if name == "swap-conflicting-CU-bindings":
                assert "CU binding association" in str(error), str(error)
        else:
            raise AssertionError(f"source proof accepted intentional {name} corruption")
    output.with_suffix(".source-guards.json").write_text(json.dumps({"detected": list(controls)}, indent=2) + "\n")




def legacy_payload(version, endian):
    """Published historical wire layouts, accepted independently by GNU."""
    strings = bytearray(b"\0")
    def name(value):
        offset = len(strings)
        strings.extend(value.encode() + b"\0")
        return offset
    names = {value: name(value) for value in ("oldint", "oldnode", "value", "next", "old_enum", "OLD_LOW", "OLD_HIGH")}
    types = bytearray()
    def header(kind, root, count, size, type_name=0):
        info = (kind << (11 if version == 1 else 26)) | (int(root) << (10 if version == 1 else 25)) | count
        types.extend(struct.pack(endian + ("IHH" if version == 1 else "III"), type_name, info, size))
    header(1, True, 0, 4, names["oldint"])
    types.extend(struct.pack(endian + "I", 0x01000020))
    header(3, False, 0, 3)  # pointer to recursive oldnode, declared next
    header(6, True, 2, 16, names["oldnode"])
    for member_name, ty, offset in (("value", 1, 0), ("next", 2, 64)):
        types.extend(struct.pack(endian + ("IHH" if version == 1 else "III"), names[member_name], ty, offset)
                     if version == 1 else struct.pack(endian + "III", names[member_name], offset, ty))
    if version == 3:
        header(5, True, 3, 1)
        types.extend(struct.pack(endian + "IIII", 1, 2, 0, 0))
    header(8, True, 2, 4, names["old_enum"])
    for enum_name, value in (("OLD_LOW", -3), ("OLD_HIGH", 99)):
        types.extend(struct.pack(endian + "Ii", names[enum_name], value))
    header(4, False, 0, 0)
    types.extend(struct.pack(endian + ("HHI" if version == 1 else "III"), 2, 1, 3))
    offsets = [0, 0, 0, 0, 0]
    offsets.append(0)  # GNU historical header includes the variable offset
    offsets.extend([0, len(types), len(strings)])
    preamble = struct.pack(endian + "HBB", 0xdff2, version, 0)
    return preamble + struct.pack(endian + "I" * len(offsets), *offsets) + types + strings


def legacy_cases(api, oracle, work, driver, env):
    passed = []
    for version in (1, 3):
        for endian in ("<", ">"):
            label = f"legacy-wire{version}-{'le' if endian == '<' else 'be'}"
            directory = work / label
            directory.mkdir(exist_ok=True)
            raw, obj = directory / "input.ctf", directory / "input.o"
            raw.write_bytes(legacy_payload(version, endian))
            # Decode by GNU before native sees the specimen, preventing a shared
            # native reader/writer misconception from making a vacuous test.
            reference_input = raw
            comparison = "gnu-exact"
            if version == 1 and endian == ">":
                # GNU 2.44 aborts while upgrading byte-swapped wire1 types.
                # Probe in an isolated process and retain that limitation. The
                # equivalent LE graph remains an independent full reference.
                probe = base.run([sys.executable, __file__, "--probe-gnu-graph", raw], check=False)
                if probe.returncode:
                    assert probe.returncode == -signal.SIGABRT and "upgrade_types_v1" in probe.stderr, (
                        f"unexpected GNU wire1 probe failure: {probe.returncode}: {probe.stderr}"
                    )
                    (directory / "gnu-reader-failure.json").write_text(json.dumps({
                        "returncode": probe.returncode, "stderr": probe.stderr[:2048],
                        "reference": "equivalent public-layout little-endian wire1 graph",
                    }, indent=2) + "\n")
                    reference_input = work / "legacy-wire1-le" / "input.ctf"
                    comparison = "gnu-exact-LE-equivalent-for-BE-wire1-after-GNU-reader-failure"
            decoded = oracle.graph(reference_input)
            assert {json.loads(shape)[0] for shape, _ in decoded["nodes"]} == ({1, 3, 4, 6, 8} if version == 1 else {1, 3, 4, 5, 6, 8})
            base.run(["objcopy", "--add-section", f".ctf={raw}", work / "empty.o", obj])
            reference, native = directory / "reference.ctf", directory / "native.o"
            api.link_files([reference_input, reference_input], reference)
            base.run([driver, "--no-fork", "--threads=1", "-r", obj, obj, "-o", native], env=env)
            base.compare(oracle, reference, native, directory / "merge")
            passed.append({"seed": label, "stage": "merge", "comparison": comparison})
    return passed


def duplicate_cu_case(api, oracle, work, driver, env):
    directory = work / "duplicate-cu-conflicts"
    directory.mkdir(exist_ok=True)
    raws, objects = [], []
    for unit in range(3):
        raw = directory / f"unit-{unit}.ctf"
        raw.write_bytes(dictionary(api, 1, unit, 1, duplicate_cu=True))
        obj = raw.with_suffix(".o")
        base.run(["objcopy", "--add-section", f".ctf={raw}", work / "empty.o", obj])
        raws.append(raw)
        objects.append(obj)
    reference, native = directory / "reference.ctf", directory / "native.o"
    api.link_files(raws, reference)
    base.run([driver, "--no-fork", "--threads=1", "-r", *objects, "-o", native], env=env)
    # Every private child retains the same original CU metadata but receives a
    # unique archive member identity, and its bindings must stay in that scope.
    source_closure_proof(api, oracle, raws, native, directory / "proof")
    scopes = oracle.graph(native)["scopes"]
    children = [scope for scope in scopes if scope["parent"] is not None]
    assert len(children) == 3 and len({scope["name"] for scope in children}) == 3
    assert {scope["cuname"] for scope in children} == {"same-cu.c"}
    try:
        base.compare(oracle, reference, native, directory / "gnu-comparison")
        comparison = "gnu-exact"
    except AssertionError as difference:
        try:
            source_closure_proof(api, oracle, raws, reference, directory / "gnu-source-proof")
        except AssertionError as loss:
            (directory / "gnu-loss.json").write_text(json.dumps({"difference": str(difference), "source_invariant_failure": str(loss)}, indent=2) + "\n")
        else:
            raise AssertionError("unexpected duplicate-CU GNU difference with intact source graph") from difference
        comparison = "exact-source-closure-after-proven-gnu-loss"
    return {"seed": "duplicate-CU-conflicts", "stage": "merge", "comparison": comparison}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", required=True, type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--seeds", type=int, default=128)
    parser.add_argument("--start-seed", type=int, default=0)
    parser.add_argument("--stop-on-failure", action="store_true")
    args = parser.parse_args()
    for tool in ("gcc", "objcopy"):
        if not shutil.which(tool):
            raise base.Unavailable(f"missing constructor oracle tool: {tool}")
    work = args.work.resolve() if args.work else Path(tempfile.mkdtemp(prefix="bald-ctf-graphs-"))
    work.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    # Keep a single immutable executable throughout the campaign even if the
    # caller rebuilds the original Cargo target concurrently.
    snapshot = work / "bald-tested"
    shutil.copy2(bald, snapshot)
    driver = work / "ld"
    driver.unlink(missing_ok=True)
    driver.symlink_to(snapshot)
    base.run(["gcc", "-c", "-x", "assembler", "/dev/null", "-o", work / "empty.o"])
    shim = base.denial_shim(work, "gcc")
    # GNU links merge CTF; ELF links default to LLD's behaviour, which keeps it as is.
    env = dict(os.environ, BALD_CACHE="0", BALD_PERSONALITY="gnu", LD_PRELOAD=str(shim))
    api, oracle = Api(), base.Oracle()
    require_nonroot_linking(api, oracle, work)
    passed, failures = [], []
    source_guards_checked = False
    for seed in range(args.start_seed, args.start_seed + args.seeds):
        case_dir = work / f"seed-{seed:05}"
        case_dir.mkdir(exist_ok=True)
        mode = seed % 8
        raws, objects = [], []
        unit_count = 3 if mode == 3 else 2 + seed % 2
        for unit in range(unit_count):
            raw = case_dir / f"input-{unit}.ctf"
            payload = bytearray(dictionary(api, seed, unit, mode))
            if seed % 5 == 0 and unit % 2 == 0:
                payload[3] |= 1
                payload = payload[:52] + zlib.compress(payload[52:])
            raw.write_bytes(payload)
            obj = raw.with_suffix(".o")
            base.run(["objcopy", "--add-section", f".ctf={raw}", work / "empty.o", obj])
            raws.append(raw)
            objects.append(obj)
        reference, native = case_dir / "reference.ctf", case_dir / "native.o"
        stages = [("merge", raws, objects)]
        for stage, gnu_inputs, native_inputs in stages:
            prefix = case_dir / stage
            try:
                api.link_files(gnu_inputs, reference)
                native.unlink(missing_ok=True)
                base.run([driver, "--no-fork", "--threads=1", "-r", *native_inputs, "-o", native], env=env)
                try:
                    base.compare(oracle, reference, native, prefix)
                    comparison = "gnu-exact"
                except AssertionError as difference:
                    # Known GNU behavior is demonstrated, never silently
                    # ignored: source closure must fail on the GNU output and
                    # pass in full on native output, with all evidence retained.
                    if mode not in (1, 3, 5, 7):
                        raise
                    proof_inputs = raws + ([raws[0]] if stage == "relink-new" else [])
                    try:
                        source_closure_proof(api, oracle, proof_inputs, reference, prefix.with_name(stage + "-gnu-negative"))
                    except AssertionError as gnu_loss:
                        prefix.with_suffix(".gnu-loss.json").write_text(json.dumps({"difference": str(difference), "source_invariant_failure": str(gnu_loss)}, indent=2) + "\n")
                    else:
                        raise AssertionError("unexpected GNU difference: its source closure is intact") from difference
                    source_closure_proof(api, oracle, proof_inputs, native, prefix)
                    comparison = "exact-source-closure-after-proven-gnu-loss"
                # Keep the source and mutation checks even when no
                # GNU-difference fallback was needed.
                if mode == 1 and stage == "merge" and not source_guards_checked:
                    source_closure_proof(api, oracle, raws, native, prefix)
                    check_source_controls(api, oracle, raws, native, prefix)
                    source_guards_checked = True
                passed.append({"seed": seed, "stage": stage, "comparison": comparison})
                # Re-link independently serialized archives, reversed input
                # ordering, and a merged archive combined with another CU.
                if stage == "merge":
                    previous_reference, previous_native = case_dir / "first.ctf", case_dir / "first.o"
                    shutil.copy2(reference, previous_reference)
                    shutil.copy2(native, previous_native)
                    stages.extend([
                        ("relink", [previous_reference], [previous_native]),
                        ("reversed", list(reversed(raws)), list(reversed(objects))),
                        ("relink-new", [previous_reference, raws[0]], [previous_native, objects[0]]),
                    ])
            except (AssertionError, OSError) as error:
                failure = {"seed": seed, "mode": mode, "stage": stage, "error": str(error), "directory": str(case_dir)}
                failures.append(failure)
                print(f"FAIL {seed}:{stage}: {error}", flush=True)
                if args.stop_on_failure:
                    break
        if failures and args.stop_on_failure:
            break
        if seed % 16 == 0:
            print(f"checked seed {seed}; {len(passed)} passes; {len(failures)} failures", flush=True)
    if not failures:
        try:
            passed.append(duplicate_cu_case(api, oracle, work, driver, env))
            passed.extend(legacy_cases(api, oracle, work, driver, env))
        except (AssertionError, OSError) as error:
            failures.append({"seed": "duplicate-CU-conflicts", "error": str(error)})
    report = {
        "bald": str(bald), "snapshot": str(snapshot),
        "binary_sha256": hashlib.file_digest(snapshot.open("rb"), "sha256").hexdigest(),
        "gnu_library": base.gnu_libctf(), "seeds": args.seeds, "start_seed": args.start_seed,
        "passed": passed, "failures": failures,
        "source_mutation_guards_checked": source_guards_checked,
        "generator": "GNU public ctf_create/add_*/write_mem APIs, independent GNU ctf_link flags0x10 reference; native ELF linking with libctf dlopen/dlmopen denied",
        "work": str(work),
    }
    (work / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(passed)} checks passed; {len(failures)} failed; artifacts {work}", flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--probe-gnu-graph":
            print(json.dumps(base.Oracle().graph(sys.argv[2])))
            sys.exit(0)
        sys.exit(main())
    except base.Unavailable as error:
        print(f"SKIP: {error}", file=sys.stderr)
        sys.exit(77)
