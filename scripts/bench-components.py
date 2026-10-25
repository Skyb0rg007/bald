#!/usr/bin/env python3
"""Compare frozen component benches; build and copy binaries first.

Each directory must contain the chosen suite's executables, named in the case
matrices below. Input construction and process startup are outside the Rust
timers. The fixed matrix uses seeded, balanced before/after order, checks output
identity, and records every sample. These are component diagnostics, not
end-to-end linker qualification.
"""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
from pathlib import Path

from bench_stats import balanced_pair_orders, paired_ratio


CASES = [
    ("c3", "mixed", 10),
    ("c3", "chain", 50),
    ("c3", "isolated", 30),
    ("c3", "sparse", 100),
    ("digest", "0", 2_000_000),
    ("digest", "64", 2_000_000),
    ("digest", "4096", 100_000),
    ("digest", "16384", 32_768),
    ("digest", "1048576", 512),
]

TEMPORAL_CASES = [
    ("raw_profile", case, 20)
    for case in ("short", "mangled", "long", "compressed", "repeated")
]

ELF_CASES = [
    ("sysv_hash", str(length), iterations)
    for length, iterations in (
        (0, 10_000), (1, 10_000), (6, 1000), (24, 250), (96, 100), (256, 50)
    )
]

GDB_CASES = [
    ("pubnames", case, iterations)
    for case, iterations in (
        ("single", 100_000), ("medium", 500), ("large", 50),
        ("unsorted", 100), ("shuffled", 100),
    )
]

REWRITE_CASES = [
    ("rewrite", case, iterations)
    for case, iterations in (
        ("u32", 200), ("i32", 200), ("u64", 200), ("i64", 200),
        ("mixed", 200), ("single", 200_000), ("growth", 200),
    )
]

RELR_CASES = [
    ("relr", f"{word}-{shape}", 100)
    for word in (4, 8)
    for shape in ("dense", "clustered", "sparse", "shuffled", "duplicates")
]

PARTITION_CASES = [
    ("partition", case, iterations)
    for case, iterations in (
        ("families", 20), ("temporal", 10), ("overlap", 10),
        ("disjoint", 20), ("uniform", 200), ("tiny", 10_000),
    )
]

NAME_INTERN_CASES = [
    ("intern", f"{count}-{shape}-{width}", iterations)
    for count, iterations in ((0, 10000), (1, 10000), (3, 10000), (32, 1000), (4096, 30), (65536, 5))
    for shape in ("reserved", "grow", "hits", "repeated")
    for width in (8, 256)
] + [("intern", f"{count}-collisions-8", 30) for count in (32, 4096)]

ICF_RETAINED_CASES = [
    ("retained", f"{threads}-{count}-{shape}-{mode}", iterations)
    for threads in (1, 4)
    for count, iterations in ((0, 100), (1, 100), (32, 100), (4096, 3), (16384, 1))
    for shape in ("singletons", "pairs", "blocks", "connected", "collisions")
    for mode in ("cold", "warm")
    if count >= 32 or shape == "singletons"
]

ICF_EXACT_CASES = [
    ("partition", f"{threads}-{count}-{shape}", iterations)
    for threads in (1, 4)
    for count, iterations in ((0, 10000), (1, 10000), (32, 2000), (4096, 50), (65536, 3))
    for shape in ("unique", "repeated", "equal", "collisions", "skew", "work")
]

PDB_HASH_CASES = [
    ("hash_stream", f"{threads}-{count}-{shape}", iterations)
    for threads in (1, 4)
    for count, iterations in ((0, 1000), (32, 200), (4096, 10), (65536, 3), (262144, 1))
    for shape in ("short", "long", "mixed", "duplicates", "ordered", "reverse", "onebucket")
]

PDB_VIRTUAL_CASES = [("virtual_names", case, 200_000) for case in (
    "empty", "lower", "upper", "normalized", "mixed", "slashes", "unicode", "nul",
    "1", "8", "15", "16", "17", "63", "64", "65", "255", "256", "257", "4096",
)]


PDB_INFO_CASES = [
    ("info", f"{count}-{shape}", iterations)
    for count, iterations in (
        (0, 50_000), (1, 30_000), (64, 1000), (4096, 100),
        (16383, 10), (16384, 10), (16385, 10), (32768, 5), (65536, 1),
    )
    for shape in ("path", "short", "long", "unicode", "random")
] + [
    ("info", f"{count}-{shape}", 1 if count == 65536 else 5)
    for count in (4096, 16384, 32768, 65536)
    for shape in ("empty", "shared")
]


PDB_INDEX_CASES = [
    ("type_index", case, iterations)
    for case, iterations in (
        ("1-small", 2000), ("1-medium", 100), ("1-large", 10),
        ("4-medium", 100), ("4-large", 10), ("1-long", 50),
        ("4-long", 50), ("1-fallback", 100),
    )
]

BASE_RELOC_CASES = [
    ("base_reloc", case, iterations)
    for case, iterations in (
        ("dense", 100), ("clustered", 100), ("sparse", 50),
        ("shuffled", 50), ("duplicates", 100), ("single", 500_000),
    )
]

EXPORT_TRIE_CASES = [
    ("export_trie", case, iterations)
    for case, iterations in (
        ("1-single", 100_000), ("1-small", 1000), ("1-large", 30),
        ("4-large", 30), ("1-prefix", 30), ("4-prefix", 30),
        ("1-reexports", 50), ("4-reexports", 50),
    )
]

ANDROID_CASES = [
    ("aps2", case, 20)
    for case in ("rel32", "rela32", "rel64", "rela64", "pack32", "pack64")
]


LEB_CASES = [
    ("leb", f"{kind}{width}", 2000 if width <= 2 else 500)
    for kind in ("u", "s") for width in range(1, 11)
] + [("leb", case, 500) for case in ("umixed", "smixed", "ugrow", "sgrow")]


DEBUG_NAMES_CASES = [
    ("merge", case, iterations)
    for case, iterations in (
        ("short", 20), ("rich", 20), ("diverse", 20),
        ("unique", 200), ("small", 2000), ("big", 20),
        ("empty", 50000), ("tiny", 30000), ("few", 10000),
        ("long64", 30), ("long256", 30), ("one", 50),
        ("nonascii", 30), ("nonascii-big", 30), ("units", 30),
    )
]


CU_VECTOR_CASES = [
    ("dedup", case, iterations)
    for case, iterations in (
        ("small", 1_000_000), ("small-unique", 1_000_000),
        ("small-alternating", 1_000_000), ("boundary", 1_000_000),
        ("sorted", 1000), ("flags", 500), ("overlap", 200),
        ("identical", 200), ("disjoint", 500), ("last", 200),
        ("three", 200), ("shuffled", 200),
    )
]


WINDOW_CASES = [
    ("windows", case, iterations)
    for case, iterations in (
        ("empty", 100_000), ("single", 100_000), ("small", 100_000),
        ("disjoint", 500), ("dense", 500), ("touching", 500),
        ("nested", 500), ("mixed", 500),
    )
]


PRUNE_CASES = [
    ("prune", case, iterations)
    for case, iterations in (
        ("single", 50_000), ("small", 10_000), ("live", 50),
        ("dead", 50), ("mixed", 50), ("sparse", 50), ("reverse", 50),
        ("mostly-live", 50),
    )
]


MSF_CASES = [
    ("pages", f"{size}-{shape}", iterations)
    for size in (512, 4096, 32768)
    for shape, iterations in (
        ("single", 500_000), ("short", 100_000),
        ("medium", 2000), ("large", 100),
    )
] + [("pages", f"{size}-image", 20) for size in (4096, 32768)]


UNWIND_GRAPH_CASES = [
    ("edges", case, iterations)
    for case, iterations in (
        ("single", 50_000), ("small", 10_000), ("large", 50),
        ("no-lsda", 50), ("no-relocations", 100), ("reversed", 50),
        ("many-refs", 50),
    )
]


GNU_CSTR_CASES = [
    ("gnu_cstr", case, iterations)
    for case, iterations in (
        ("empty", 5000), ("0", 5000), ("1", 5000), ("3", 5000),
        ("2", 5000), ("4", 5000), ("6", 2000), ("8", 2000),
        ("15", 1000), ("16", 1000), ("17", 1000), ("20", 1000),
        ("24", 1000), ("32", 500), ("64", 250),
        ("96", 250), ("256", 100), ("mixed", 500),
        ("unterminated", 250), ("unaligned", 1000),
    )
]


SFRAME_CASES = [
    ("merge_tables", case, iterations)
    for case, iterations in (
        ("single", 100_000), ("small", 20_000), ("large", 50),
        ("many", 50), ("uneven", 50), ("big-endian", 50),
        ("reversed", 50), ("no-relocs", 50),
    )
]


PREVIEW_CASES = [
    ("preview", case, iterations)
    for case, iterations in (
        ("single", 10_000), ("small", 5000), ("empty", 10_000),
        ("hit", 20), ("gap", 20), ("cross", 20),
        ("whole", 50), ("whole-empty", 100),
    )
]


DEBUG_COMPRESS_CASES = [
    ("streams", f"{codec}-{length}-{pattern}", iterations)
    for codec in ("zlib0", "zlib6", "zstd")
    for length, pattern, iterations in (
        (0, "words", 2000), (64, "words", 2000), (4096, "words", 500),
        (65536, "words", 100), (1048576, "words", 10),
        (1048576, "random", 10), (1048577, "random", 10),
        (2097159, "words", 5),
    )
]


RADIX_CASES = [
    ("radix", f"{format}-{shape}", iterations)
    for format in ("wide", "compact")
    for shape, iterations in (
        ("empty", 100_000), ("single", 100_000), ("tiny", 50_000),
        ("packed", 200), ("short", 200), ("medium", 100),
        ("long", 30), ("unaligned", 30), ("mixed", 50), ("huge", 100),
    )
]


LEB_READ_CASES = [
    ("decode", f"{kind}-{shape}", 2000)
    for kind in ("unsigned", "signed")
    for shape in ("1", "2", "3", "5", "10", "mixed", "padded")
]


CODEVIEW_REPLAY_CASES = [
    ("replay", f"{shape}-{count}", iterations)
    for shape in ("prefix", "suffix", "middle")
    for count, iterations in ((0, 2000), (16, 1000), (4096, 30), (65536, 5), (262144, 2))
]


FRAGMENT_LIVE_CASES = [
    ("live", f"{shape}-{count}", 1000 if count == 4096 and shape != "mixed" else iterations)
    for shape in ("none", "bits", "short", "mixed")
    for count, iterations in ((0, 100_000), (1, 100_000), (16, 10_000), (4096, 30))
] + [("live", "large-1", 1000), ("live", "large-16", 100), ("live", "large-128", 10)]


PUBLIC_UPDATE_CASES = [
    ("public_update", f"{size}-{shape}", iterations)
    for size, iterations in (("empty", 5000), ("single", 1000),
                             ("small", 500), ("medium", 10), ("large", 2))
    for shape in ("short", "long", "mixed")
]


FUNCTION_NAMES_CASES = [
    ("collect_names", f"serial-{objects}-{functions}-{shape}", iterations)
    for objects, functions, iterations in ((0, 0, 100_000), (1, 1, 10_000),
        (32, 1, 2000), (4096, 1, 50), (4096, 16, 10), (64, 1024, 10), (1, 65536, 10))
    for shape in ("dense", "sparse", "off", "none")
] + [("collect_names", "parallel-4096-16-dense", 10)]


GLOBAL_ORDER_CASES = [
    ("global_order", f"{count}-{shape}", iterations)
    for count, iterations in ((0, 10_000), (1, 10_000), (32, 1000), (4096, 30), (65536, 5))
    for shape in ("none", "ordered", "reversed", "fanout")
]


CHAIN_BUILD_CASES = [
    ("chains", f"{count}-{page}-{segments}", iterations)
    for count, page, iterations in ((0, 16384, 10000), (1, 16384, 10000),
        (32, 32, 2000), (32, 16384, 2000), (65536, 32, 10),
        (65536, 4096, 10), (65536, 16384, 10), (65536, 65535, 10),
        (262144, 4096, 3), (262144, 16384, 3), (262144, 65535, 3))
    for segments in (1, 4)
]


SEGMENT_ORDER_CASES = [
    ("segments", f"{chunks}-{keys}-{shape}", iterations)
    for chunks, keys, iterations in ((0, 0, 20000), (1, 1, 10000), (32, 5, 2000),
        (4096, 5, 100), (65536, 5, 5), (65536, 256, 5),
        (65536, 16384, 3), (65536, 65536, 2))
    for shape in ("interleaved", "grouped", "ranked")
]


PDB_NAMES_CASES = [
    ("names", f"{count}-{length}-{update}", iterations)
    for count, iterations in ((0, 2000), (32, 1000), (16384, 20), (131072, 3))
    for length in ("short", "long")
    for update in ("hit", "one", "many")
]


PDB_USES_CASES = [
    ("writeback", f"{kind}-{shape}-{count}", iterations)
    for kind in ("types", "globals")
    for count, iterations in ((16, 2000), (4096, 100), (65536, 10))
    for shape in ("dense", "gaps", "sparse", "append")
] + [("writeback", "both-unchanged-0", 5000), ("writeback", "both-unchanged-65536", 5000),
     ("writeback", "types-dense-1", 5000), ("writeback", "globals-dense-1", 5000)]


MERGE_PIPELINE_CASES = [
    ("pipeline", f"{mode}-{units}", 200 if units == 32768 else 2000)
    for mode in ("disabled", "enabled")
    for units in (0, 1, 64, 1729, 2638, 32768)
]


EXPORT_READ_CASES = [
    ("lookup", f"{shape}-{query}-{count}", iterations)
    for shape in ("flat", "long", "wide")
    for query in ("hit", "miss", "early")
    for count, iterations in ((1, 500000), (32, 5000), (16384, 50))
] + [("lookup", "flat-hit-0", 2000000)]


REL_STRTAB_CASES = [
    ("strtab", f"{count}-{length}-{shape}", iterations)
    for count, iterations in ((1, 500000), (32, 10000), (16384, 30), (131072, 3))
    for length in ("short", "long")
    for shape in ("unique", "mixed", "hits")
] + [("strtab", "0-short-unique", 500000)]

NAME_HASH_CASES = [
    ("names", str(length), 20 if length >= 1024 else 1000)
    for length in (0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1024, 8192, 8193)
] + [("names", "llvm", 1000), ("names", "rust", 1000)]


DEBUG_SPLIT_CASES = [
    ("split", f"{kind}-{operation}-{count}", iterations)
    for kind in ("32le", "32be", "64le", "64be")
    for operation in ("rewrite", "split")
    for count, iterations in ((0, 500), (1024, 100), (65536, 5))
]


AR_NAMES_CASES = [
    ("long_names", f"{operation}-{dialect}-{count}-{length}", iterations)
    for operation in ("lookup", "parse")
    for dialect in ("ms", "gnu")
    for count, iterations in ((1, 10000), (64, 100), (2048, 3))
    for length in (16, 128)
] + [
    ("long_names", f"lookup-native-{count}-{length}", iterations)
    for count, iterations in ((1, 10000), (64, 100), (2048, 3))
    for length in (16, 128)
] + [("long_names", f"{operation}-ms-0-16", 10000)
     for operation in ("lookup", "parse")]
RELOC_COPY_CASES = [
    ("copy", f"{count}-{mode}", iterations)
    for count, iterations in ((0, 100000), (1, 100000), (32, 10000),
                              (65536, 100), (1048576, 10))
    for mode in ("full", "compact", "wide")
]

RELOC_BORROW_CASES = [
    ("borrow", f"{representation}-{shape}", iterations)
    for representation in ("full", "compact")
    for shape, iterations in (("empty", 1_000_000), ("single", 1_000_000), ("small", 100_000), ("many", 500))
] + [("borrow", "full-unaligned", 500)]


CODE_SEGMENT_CASES = [
    ("segments", f"{count}-{mode}", 100 if count >= 4096 and mode in ("sparse", "none", "types") else iterations)
    for count, iterations in ((0, 20000), (1, 10000), (32, 1000),
                              (128, 100), (129, 100), (4096, 5), (8192, 3))
    for mode in ("data", "wide", "sparse", "none", "types", "unordered")
]


PE_EXPORT_MERGE_CASES = [
    ("requests", f"{operation}-gnu-{shape}-{count}-{length}", iterations)
    for operation in ("merge", "plan")
    for shape in ("unique", "duplicates", "aliases")
    for count, iterations in ((1, 2000), (64, 100), (16384, 2))
    for length in (16, 192)
] + [
    ("requests", f"{operation}-msvc-unique-{count}-{length}", iterations)
    for operation in ("merge", "plan")
    for count, iterations in ((1, 2000), (64, 100), (16384, 2))
    for length in (16, 192)
] + [("requests", f"{operation}-gnu-unique-0-16", 5000)
     for operation in ("merge", "plan")] + [
    ("requests", f"{operation}-gnu-{shape}-{count}-{length}-shuffled", iterations)
    for operation in ("merge", "plan")
    for shape in ("unique", "duplicates", "aliases")
    for count, iterations in ((64, 100), (16384, 2))
    for length in (16, 192)
]
ALIAS_CASES = [
    ("aliases", f"{operation}-{count}-{shape}", 100 if count == 2048 and shape != "reverse" else iterations)
    for operation in ("collect", "resolve")
    for count, iterations in ((0, 100000), (1, 100000), (32, 10000), (2048, 3))
    for shape in ("direct", "forward", "reverse", "blocks", "missing")
] + [("aliases", f"{operation}-65536-{shape}", 3)
     for operation in ("collect", "resolve") for shape in ("direct", "forward", "blocks")]


ALIAS_EXPAND_CASES = [
    ("aliases", f"expand-{count}-{shape}", 100 if count == 2048 and shape != "reverse" else iterations)
    for count, iterations in ((0, 100000), (1, 100000), (32, 10000), (2048, 3))
    for shape in ("direct", "forward", "reverse", "blocks", "missing")
] + [("aliases", f"expand-65536-{shape}", 3) for shape in ("direct", "forward", "blocks")] + [
    ("aliases", f"{operation}-2048-direct", 100) for operation in ("collect", "resolve")
]


GC_RANK_CASES = [
    ("rank", f"{mode}-{shape}", 500_000 if shape == "small" else 1000)
    for mode in ("generic", "popcnt")
    for shape in ("small", "sequential", "random", "zero", "last")
]
SNAPSHOT_CASES = [
    ("snapshot", f"{count}-{shape}-{width}", iterations)
    for count, iterations in ((0, 10000), (1, 10000), (32, 1000), (4096, 30), (65536, 3))
    for shape in ("serial", "ranked", "mixed")
    for width in ("short", "long")
]

C3_DENSITY_CASES = [
    ("density", f"{count}-{shape}", iterations)
    for count, iterations in ((0, 100000), (1, 50000), (32, 2000), (4096, 30), (65536, 5))
    for shape in ("mixed", "chain", "self", "sparse", "zeros", "huge")
] + [("c3", case, iterations) for case, iterations in
     (("mixed", 10), ("chain", 50), ("isolated", 30), ("sparse", 100))]


FLATTEN_SHAPES = (
    ("none", 2000), ("empty1", 2000), ("empty32", 500),
    ("empty1024", 30), ("reserved32", 100), ("single", 2000),
    ("small", 500), ("dense", 100), ("sparse", 30), ("large", 30),
)
FLATTEN_CASES = [("flatten", f"1-{shape}", rounds) for shape, rounds in FLATTEN_SHAPES]
FLATTEN_PAR_CASES = [("flatten", f"4-{shape}", rounds) for shape, rounds in FLATTEN_SHAPES]


COFF_DIRECTIVE_CASES = [
    ("tokenize", f"{shape}-{length}-{count}", iterations)
    for shape in ("plain", "quoted", "escaped", "doubled", "whole", "bare", "mixed", "paths", "dense")
    for length in (8, 64, 256)
    for count, iterations in ((1, 10000), (64, 200), (4096, 3))
] + [("tokenize", f"{shape}-0-1", 10000)
     for shape in ("plain", "quoted", "escaped", "doubled", "whole", "bare", "mixed", "paths", "dense")
] + [("tokenize", "plain-0-0", 50000)]


DYN_HASH_CASES = [
    ("hashes", f"both-{length}", 1000 if length < 32 else 250)
    for length in (0, 1, 3, 4, 6, 7, 8, 9, 15, 16, 24, 32, 64, 96, 256, 1024)
] + [
    ("hashes", f"{style}-{shape}", 2000)
    for style in ("both", "gnu", "sysv")
    for shape in ("llvm", "ripgrep")
] + [("hashes", f"{style}-{shape}", 5)
     for style in ("both", "gnu", "sysv")
     for shape in ("llvm-export", "ripgrep-export")]


PE_COFF_SYMTAB_CASES = [
    ("symtab", f"{shape}-{length}-{count}", iterations)
    for shape in ("synthetic", "absolute", "thunks", "slots", "mixed", "referenced", "retained")
    for length in (8, 32, 256)
    for count, iterations in ((1, 20000), (64, 1000), (4096, 10))
] + [("symtab", "absolute-8-0", 50000), ("symtab", "disabled-32-4096", 50000)]


GNU_TABLE_CASES = [
    ("gnu_table", f"{word}-{mode}-{shape}", iterations)
    for word in (32, 64)
    for mode in ("cached", "names")
    for shape, iterations in (("0", 100000), ("1", 100000), ("8", 30000),
                              ("64", 5000), ("4096", 100), ("65536", 10),
                              ("llvm", 100000), ("ripgrep", 100000),
                              ("llvmexport", 100), ("ripgrepexport", 100))
]


GCC_LTO_SCAN_CASES = [
    ("gcc_lto", f"{tables}-{length}-{comdat}-{count}", iterations)
    for tables in (1, 4)
    for length in (8, 64, 256)
    for comdat in (0, 64, 256)
    for count, iterations in ((1, 50000), (64, 1000), (4096, 20))
] + [("gcc_lto", f"{tables}-{length}-0-4096", 20)
     for tables in (1, 4) for length in (0, 1, 7, 15, 16, 17, 31, 32)
] + [("gcc_lto", f"{tables}-8-{comdat}-4096", 20)
     for tables in (1, 4) for comdat in (1, 15, 16, 17, 31, 32)
] + [("gcc_lto", case, 50000) for case in ("0-8-0-0", "1-8-0-0")]


CODEVIEW_CRC_CASES = [
    ("record_crc", f"{mode}-{length}", iterations)
    for mode in ("crc", "hash")
    for length, iterations in ((0, 20000), (1, 20000), (4, 20000), (8, 20000),
        (12, 10000), (16, 10000), (17, 5000), (18, 5000), (19, 5000), (20, 5000), (21, 5000), (24, 5000), (28, 5000), (32, 5000), (33, 5000), (36, 5000), (48, 5000),
        (64, 5000), (128, 2000), (256, 1000), (1024, 200), (16384, 20))
    if mode == "crc" or (length >= 8 and length % 4 == 0)
]


GLOBAL_SET_CASES = [
    ("global_set", f"{members}-{globals}-{order}", iterations)
    for members, globals, iterations in ((0, 1, 100000), (1, 131072, 100000),
        (4095, 262144, 1000), (4096, 4096, 1000), (4096, 262144, 1000),
        (65536, 262144, 100), (65536, 4194304, 20), (1048576, 4194304, 10))
    for order in ("sequential", "shuffled")
] + [("global_set", "4096-1-duplicate", 10000)] + [
    ("global_set", f"real-{shape}", 1000)
    for shape in ("llvmexport1", "ripgrepexport1")
]


PE_IMAGE_READ_CASES = [
    ("read", f"{shape}-{length}-{patches}", iterations)
    for shape in ("before", "after", "gap", "unaligned", "first", "middle", "last")
    for patches in ((1, 64, 4096) if shape in ("before", "after", "gap", "unaligned") else (1, 64))
    for length, iterations in ((0, 20000), (64, 20000), (4096, 10000),
        (8192, 5000), (16384, 2000), (16385, 2000), (65536, 500), (1048576, 100), (16777216, 10))
] + [("read", f"none-{length}-0", iterations)
     for length, iterations in ((0, 20000), (64, 20000), (4096, 10000),
        (8192, 5000), (16384, 2000), (16385, 2000), (65536, 500), (1048576, 100), (16777216, 10))]

RANGE_BUILD_CASES = [
    ("range_build", f"{count}-{shape}", iterations)
    for count, iterations in ((0, 100000), (1, 100000), (2, 100000), (3, 100000),
                              (16, 10000), (4096, 100), (65536, 20))
    for shape in ("ordered", "shuffled", "nested")
] + [("range_build", f"{count}-native", 1000) for count in (32, 256)]


GNU_ORDER_CASES = [
    ("gnu_order", f"1-{mode}-{count}", iterations)
    for mode in ("cached", "uncached")
    for count, iterations in ((0, 5000), (1, 5000), (7, 5000), (8, 2000),
        (32, 2000), (256, 500), (1023, 200), (1024, 200), (1027, 200),
        (1028, 200), (4096, 50), (16384, 10))
]


CACHE_RANGE_CASES = [
    ("ranges", f"{shape}-{count}", iterations)
    for shape in ("ordered", "random", "max", "first", "middle", "last", "truncated", "oversized")
    for count, iterations in ((0, 100000), (1, 100000), (2, 50000), (3, 50000), (4, 50000), (16, 20000),
        (64, 10000), (4096, 200), (65536, 20))
    if count != 0 or shape in ("ordered", "random", "max", "truncated", "oversized")
]


VENEER_RANGE_CASES = [("ranges", f"{count}-{shape}", iterations)
    for count, iterations in ((0, 100000), (1, 100000), (8, 20000), (32, 10000),
                               (256, 1000), (4096, 50), (65536, 5))
    for shape in ("ordered", "reverse", "shuffled", "nested", "overlap", "ties", "mixed")] + [
    ("ranges", f"{count}-native", iterations)
    for count, iterations in ((8, 20000), (256, 1000), (4096, 50))]


RECORD_HEX_CASES = [("records", f"{kind}-{length}-{shape}", iterations)
    for kind in ("ihex", "srec")
    for length, iterations in ((0, 20000), (1, 20000), (15, 20000), (16, 20000),
                               (17, 10000), (4096, 100), (1048576, 2))
    for shape in ("low", "high", "boundary", "split")]


PE_IMAGE_DIGEST_CASES = [
    ("digest_of", f"{shape}-{count}", iterations)
    for shape in ("zero", "ordered", "random")
    for count, iterations in ((0, 1000000), (1, 1000000), (2, 100000), (3, 100000),
        (4, 100000), (7, 100000), (8, 100000), (14, 100000), (15, 100000),
        (16, 100000), (31, 50000), (32, 50000), (63, 20000), (64, 20000),
        (255, 2000), (256, 2000), (4095, 200), (4096, 200), (65536, 20))
] + [("digest_of", f"{shape}-{size}",
         (1000000 if size <= 1048576 else 1000) if shape == "cached" else iterations)
     for shape in ("fresh", "cached", "patched")
     for size, iterations in ((0, 1000000), (1, 1000000), (64, 500000),
         (4096, 20000), (1048575, 100), (1048576, 100), (1048577, 100),
         (3145805, 30))]


PE_PDB_GROUP_CASES = [("groups", f"{count}-{shape}-{length}", iterations)
    for count, iterations in ((0, 100000), (1, 100000), (8, 20000), (64, 2000), (4096, 20), (65536, 2))
    for shape in ("one", "few", "ordered", "reverse", "random")
    for length in ("short", "long")]


PE_PDB_STRING_CASES = [("strings", f"{count}-{length}-{shape}-{storage}", iterations)
    for count, iterations in ((1, 20000), (64, 500), (4096, 5))
    for length in (0, 1, 8, 31, 63, 64, 255, 4095)
    for shape in ("valid", "tail", "missing")
    for storage in ("borrowed", "owned")]


PE_BINDING_CASES = [("bindings", f"{shape}-{count}", iterations)
    for shape in ("defined", "mixed", "first", "middle", "last", "duplicate", "truncated", "oversized")
    for count, iterations in ((0, 1000000), (1, 500000), (2, 200000), (3, 100000),
                               (4, 100000), (8, 50000), (16, 20000), (256, 2000), (4096, 100), (65536, 10))]


NOTE_ORDER_CASES = [("order", f"{count}-{shape}-{length}",
                     min(iterations, 1000) if shape == "oversupply" else iterations)
    for count, iterations in ((0, 100000), (1, 50000), (8, 10000), (64, 1000), (4096, 5), (65536, 1))
    for shape in ("none", "ordered", "reverse", "shuffled", "missing", "mixed", "duplicates", "oversupply", "aliases")
    for length in ("short", "long")]


CODE_NOP_CASES = [('fill',f'x86-{n}',5000000 if n<=64 else 500000 if n==256 else 20000 if n==4096 else 1000 if n==65536 else 200) for n in [*range(22),31,64,256,4096,65536,1048576]] + [('fill',f'{kind}-{n}',5000000 if n<100 else 20000) for kind in ['arm','lld'] for n in [0,16,4096]] + [('fill',f'native-{name}',iterations) for name,iterations in [('musl',100000),('w5',20000),('w8',100),('w10',200)]]


SPEC_CANDIDATE_CASES = [("candidates", f"{count}-{shape}-{length}-{mode}",
                         min(iterations, max(10, 200000 // max(1, count))) if mode == "walk" else iterations)
    for count, iterations in ((0, 1000000), (1, 500000), (31, 200000), (32, 200000),
                               (256, 100000), (4096, 50000), (65536, 20000))
    for shape in ("hit", "miss", "duplicate", "chains", "mixed", "wildcard")
    for length in ("short", "long")
    for mode in ("lookup", "walk")]


DYN_PARTITION_CASES = [('metadata',f'{n}-{shape}',100000 if n==0 else 30000 if n==1 else 10000 if n==8 else 1000 if n==256 else 50 if n==4096 else 20) for n in [0,1,8,256,4096,16384] for shape in ['ordinary','canonical','mixed','exports','overlap']] + [('metadata',f'{n}-export-only',1000 if n==256 else 50 if n==4096 else 20) for n in [256,4096,16384]] + [('metadata',f'4096-{shape}-sysv',50) for shape in ['canonical','mixed','overlap']] + [('metadata',f'{n}-ordinary',2000) for n in [131,251]]


COPY_SLOT_CASES = [('slots','0-none',10000000)]+[('slots',f'{n}-{shape}',500000 if n==1 else 200000 if n==2 else 100000 if n==8 else 10000 if n==64 else 2000 if n==256 else 100) for n in [1,2,8,64,256,4096] for shape in ['none','large','small','paired','nonleading','invalid','displaced']]

COPY_SLOT_CASES += [('slots', '1-missing', 500000), ('slots', '4096-missing', 100)]


REL_COMPRESS_FIELD_CASES = [("fields", f"{count}-{format}-{shape}", iterations)
    for count, iterations in ((1, 20000), (2, 20000), (8, 5000), (64, 1000), (4096, 20), (65536, 2))
    for format in ("32le", "32be", "64le", "64be")
    for shape in ("none", "allocated", "nobits", "empty")
] + [("fields", f"{count}-{format}-{shape}", iterations)
     for count, iterations in ((2, 10000), (8, 10), (64, 2))
     for format in ("32le", "32be", "64le", "64be")
     for shape in ("zlib", "zstd")]


LEDGER_FORGET_CASES = [("forget", f"{count}-{removals}-{shape}-{length}",
                         max(iterations, 16) if shape in ("first", "front") else iterations)
    for count, removals, iterations in ((0, 0, 10000), (0, 64, 10000),
        (1, 512, 500), (8, 512, 100), (16, 8, 1000), (16, 16, 500),
        (31, 33, 100), (32, 32, 100), (128, 9, 100),
        (64, 16, 200), (64, 64, 50), (512, 64, 10), (4096, 512, 4))
    for shape in ("missing", "mixed", "first", "front", "last", "aliases")
    for length in ("short", "long")
] + [("forget", f"{count}-{removals}-ends-{length}", iterations)
     for count, removals, iterations in ((64, 64, 50), (512, 64, 10), (4096, 512, 4))
     for length in ("short", "long")
] + [("forget", f"16-{removals}-{shape}-{length}", 50 if removals == 64 else 1)
     for removals in (64, 65536)
     for shape in ("near", "missing", "mixed")
     for length in ("short", "long")]


# Header-length and capacity controls for complete record serialization.
RECORD_HEX_CASES += [("records", f"srec-{length}-{shape}", iterations)
    for length, iterations in ((0, 20000), (16, 20000), (4096, 100))
    for shape in ("name0", "name40", "name80")]


PROVIDER_ENCODE_CASES = [("provider", f"{kind}-{count}-{shape}-{mode}", iterations)
    for kind in ("owner", "selection")
    for count, iterations in ((0, 100000), (1, 100000), (8, 20000), (64, 2000), (4096, 50), (65536, 5))
    for shape in ("rows", "align", "mixed", "invalid")
    for mode in ("encode", "decode")
] + [("provider", f"index-{count}-{shape}-{mode}", max(iterations, 500) if mode == "lookup" else iterations)
     for count, iterations in ((0, 10000), (1, 10000), (8, 10000), (128, 1000), (129, 1000), (4096, 50), (65536, 5))
     for shape in ("sorted", "reverse", "shuffled")
     for mode in ("encode", "lookup")]

PROVIDER_SYSTEM_CASES = [("provider_system", case, iterations)
                         for _, case, iterations in PROVIDER_ENCODE_CASES]


LOADER_QUEUE_CASES = [("closure", "0-roots", 2000000)] + [
    ("closure", f"{count}-{shape}", iterations)
    for count, iterations in ((1, 200000), (2, 200000), (8, 100000), (64, 2000), (256, 200))
    for shape in ("roots", "chain", "cycle", "fanout", "diamonds", "repeated", "fanin",
                  "missing", "aliases", "ignored", "unretained", "duplicate-roots")
] + [("closure", f"1024-{shape}", 20)
     for shape in ("roots", "chain", "diamonds", "repeated", "fanin")]


# Exact native DSO-closure inputs, restored by the report's replay preparer.
LOADER_QUEUE_CASES += [("closure", f"native-{index}", iterations)
    for index, iterations in enumerate((10000, 50000, 500000, 500000, 500000,
                                        100000, 100000, 100000, 2000))]


LAYOUT_SEQUENCE_CASES = [("sequence", f"{count}-{shape}-{domain}-{mode}", iterations)
    for count, iterations in ((0, 50000), (1, 50000), (8, 20000), (64, 2000), (4096, 50), (65536, 5))
    for shape in ("pow2", "odd", "zero")
    for domain in ("short", "long")
    for mode in ("none", "miss", "hit", "bad")
] + [("sequence", f"{count}-{shape}-short-{mode}", iterations)
     for count, iterations in ((1, 50000), (8, 20000), (64, 2000), (4096, 50))
     for shape in ("align0", "overflow")
     for mode in ("none", "miss", "bad")]

LAYOUT_SEQUENCE_SYSTEM_CASES = [("sequence_system", case, iterations)
                                for _, case, iterations in LAYOUT_SEQUENCE_CASES]


ELF_STEP_CASES = [("step", f"{magic}-{shape}-{mode}", 50000)
    for magic in ("normal", "nmagic", "omagic")
    for shape in ("file", "write", "bss", "tls", "tlsnext", "relro", "emptyrelro", "exitrelro", "large")
    for mode in ("none", "miss", "hit", "bad")
] + [("step", f"{magic}-{shape}-{mode}", 50000)
     for magic in ("normal", "nmagic", "omagic")
     for shape in ("badalign", "overflow")
     for mode in ("none", "miss", "bad")]
ELF_STEP_SYSTEM_CASES = [("step_system", case, iterations)
                         for _, case, iterations in ELF_STEP_CASES]


STATE_MAP_CASES = [("state_map", f"{count}-{pages}-{width}-{operation}", iterations)
    for count, iterations in ((0, 10000), (1, 10000), (64, 1000), (4096, 20))
    for pages in ("shared", "local")
    for width in (16, 256)
    for operation in ("build", "read", "warm", "edit", "insert", "delete", "noop")
] + [("state_map", f"65536-{pages}-{width}-{operation}", 3)
     for pages in ("shared", "local")
     for width in (16, 256)
     for operation in ("build", "read", "edit")]
STATE_MAP_SYSTEM_CASES = [("state_map_system", case, iterations)
                          for _, case, iterations in STATE_MAP_CASES]


MACHO_LAYOUT_SORT_CASES = [("layout_sort", f"{count}-{shape}-{geometry}-{mode}", iterations)
    for count, iterations in ((0, 1000), (1, 1000), (8, 500), (64, 100), (1024, 5), (8192, 1))
    for shape in ("sorted", "reverse", "shuffle", "ties", "objc")
    for geometry in ("plain", "incr")
    for mode in ("none", "miss", "hit")]
MACHO_LAYOUT_SORT_SYSTEM_CASES = [("layout_sort_system", case, iterations)
                                 for _, case, iterations in MACHO_LAYOUT_SORT_CASES]


GSI_PARSE_CASES = [("parse", "0-dense", 2000)] + [
    ("parse", f"{count}-{shape}", iterations)
    for count, iterations in ((1, 2000), (8, 2000), (32, 2000), (256, 1000),
                              (4096, 200), (16384, 100), (65536, 30), (262144, 10),
                              (1048576, 5), (4194304, 2))
    for shape in ("dense", "single", "sparse", "striped", "nearfull", "unclaimed")]


GSI_PARSE_CASES += [("parse", f"native-{index}", iterations)
    for index, iterations in enumerate((2000, 2000, 1000, 1000, 100, 100))]


RESOURCE_EMIT_CASES = [("emit", "empty", 200000), ("emit", "manifest", 5000)] + [
    ("emit", f"{count}-{shape}", iterations)
    for count, iterations in ((1, 500), (8, 200), (128, 50), (2048, 10), (16384, 3))
    for shape in ("id", "unicode", "languages", "sources", "duplicates")] + [
    ("emit", f"native-{i}", n) for i, n in enumerate((500, 50, 10))]


STATE_PAGE_CASES = [("state_map", f"{count}-{pages}-{width}-build", iterations)
    for count, iterations in ((0, 5000), (1, 5000), (14, 5000), (15, 5000), (16, 5000),
        (84, 1000), (85, 1000), (86, 1000), (227, 1000), (228, 1000),
        (1364, 100), (1365, 100), (1366, 100), (4096, 20), (65536, 3))
    for pages in ("shared", "local")
    for width in (16, 256)
] + [("state_map", f"{count}-{pages}-4096-build", iterations)
     for count, iterations in ((1, 1000), (2, 1000), (15, 200), (16, 200), (256, 20))
     for pages in ("shared", "local")
] + [("state_map", f"{count}-{pages}-{width}-{operation}", iterations)
     for count, iterations in ((1, 5000), (4096, 500))
     for pages in ("shared", "local")
     for width in (16, 256)
     for operation in ("read", "warm")]
STATE_PAGE_SYSTEM_CASES = [("state_map_system", case, iterations)
                           for _, case, iterations in STATE_PAGE_CASES]


MACHO_STATE_REF_CASES = [("state_encode", f"{count}-{width}-{mode}", iterations)
    for count, iterations in ((0, 5000), (1, 2000), (32, 100), (512, 20), (4096, 3))
    for width in (1, 16)
    for mode in ("global", "import", "mixed", "missing", "selector", "weak")
] + [("state_encode", f"{count}-0-empty", iterations)
     for count, iterations in ((0, 5000), (1, 2000), (32, 100), (512, 20), (4096, 3))]
MACHO_STATE_REF_SYSTEM_CASES = [("state_encode_system", case, iterations)
                               for _, case, iterations in MACHO_STATE_REF_CASES]


ORDERED_BLOCK_CASES = [("ordered_blocks", f"{count}-{width}-{shape}-{op}", iterations)
    for count, iterations in ((1, 2000), (16, 200), (256, 10), (2048, 2))
    for width in (1, 8) for shape in ("tls", "callbacks", "both", "wide")
    for op in ("record", "update")
] + [("ordered_blocks", f"{count}-0-empty-{op}", iterations)
     for count, iterations in ((0, 10000), (1, 2000), (2048, 10))
     for op in ("record", "update")]
ORDERED_BLOCK_SYSTEM_CASES = [("ordered_blocks_system", case, iterations)
                             for _, case, iterations in ORDERED_BLOCK_CASES]


WEAK_OWNER_CASES = [("owner_facts", f"{sections}-{aliases}-{source}-{names}", iterations)
    for sections, counts in ((1, ((0, 5000), (1, 5000), (16, 500), (128, 50))),
                             (64, ((0, 500), (1, 500), (16, 100), (128, 10))),
                             (1024, ((0, 100), (1, 100), (16, 10), (128, 1))))
    for aliases, iterations in counts for source in ("local", "absolute", "mixed")
    for names in ("unique", "repeat")]


RESOURCE_MERGE_CASES = [("merge", "empty", 200000), ("merge", "manifest", 5000),
                        ("merge", "pass-through", 5000)] + [
    ("merge", f"{count}-{shape}", iterations)
    for count, iterations in ((1, 500), (8, 200), (64, 100), (512, 20), (4096, 3), (16384, 2))
    for shape in ("ordered", "reverse-table", "shuffled-table", "reverse-leaves",
                  "duplicates", "shared-leaf", "prefix")
    if count <= 4096 or shape == "ordered"] + [("merge", "1-extra", 500)] + [
    ("merge", f"{tool}-{i}", iterations)
    for tool in ("cvtres", "windres")
    for i, iterations in enumerate((500, 50, 10))]


MACHO_COPY_RUN_CASES = [("state_encode", f"{count}-{width}-{mode}", iterations)
    for count, iterations in ((1, 2000), (32, 100), (512, 20), (4096, 3))
    for width in (1, 16, 128) for mode in ("copies", "mixedcopies", "absentcopies")
] + [("state_encode", f"{count}-0-copies", iterations)
     for count, iterations in ((0, 5000), (1, 2000), (32, 100), (512, 20), (4096, 3))
] + [("state_encode", f"{count}-16-{mode}", iterations)
     for count, iterations in ((1, 2000), (32, 100), (4096, 3))
     for mode in ("global", "import", "mixed")]
MACHO_COPY_RUN_SYSTEM_CASES = [("state_encode_system", case, iterations)
                              for _, case, iterations in MACHO_COPY_RUN_CASES]


SECTION_SEGMENT_CASES = [("segments", f"{count}-{shape}", iterations)
    for count, iterations in ((0, 20000), (1, 20000), (8, 5000), (64, 1000), (512, 200), (4096, 20))
    for shape in ("flat", "mixed", "split", "tbss")]
SECTION_SEGMENT_CASES += [("segments", f"64-{shape}", 1000) for shape in ("off", "execute")]
SECTION_SEGMENT_CASES += [("segments", f"replay-{name}", 2000) for name in ("bash", "clang")]


ORDERED_DECODE_CASES = [("ordered_decode", f"{count}-{width}-{shape}", iterations * (8 if width <= 1 else 2))
    for count, iterations in ((1, 10000), (16, 1000), (256, 50), (4096, 3))
    for width in (0, 1, 16, 128) for shape in ("tls", "callbacks")
] + [("ordered_decode", f"{count}-{width}-wide", iterations * 4)
     for count, iterations in ((1, 10000), (256, 50), (4096, 3))
     for width in (0, 16)
] + [("ordered_decode", "0-0-tls", 1000000)
] + [("ordered_decode", f"{count}-16-{shape}", 1000000 if shape == "badcount" else iterations * 4)
     for count, iterations in ((1, 10000), (256, 50))
     for shape in ("badcount", "truncated")]
ORDERED_DECODE_SYSTEM_CASES = [("ordered_decode_system", case, iterations)
                              for _, case, iterations in ORDERED_DECODE_CASES]


SECTION_PLAN_CASES = SECTION_SEGMENT_CASES + [
    ("segments", f"{count}-{shape}", iterations)
    for count, iterations in ((1, 20000), (64, 1000), (512, 100))
    for shape in ("named", "unallocated", "partial", "repeat")]


ORDERED_PARTICIPANT_CASES = [("ordered_participants", f"{count}-{shape}-{mask}", iterations)
    for count, iterations in ((1, 40000), (16, 4000), (256, 500), (4096, 30), (65536, 2))
    for shape in ("seed", "sparse", "replace", "retire", "interleave", "updates")
    for mask in (1, 2, 3)
] + [("ordered_participants", "0-seed-3", 200000)
] + [("ordered_participants", f"{count}-{shape}-{mask}", iterations)
     for count, iterations in ((1, 40000), (4096, 30), (65536, 2))
     for shape in ("seed", "interleave") for mask in (0, 4)]


GUARD_OWNER_RECORD_CASES = [("guard_owner_record", f"{count}-{width}-{shape}-{kinds}", iterations)
    for count, iterations in ((1, 3000), (16, 300), (256, 20), (4096, 2))
    for width in (1, 16) for shape in ("unique", "shared", "sparse", "rooted")
    for kinds in (1, 5)
] + [("guard_owner_record", f"{count}-128-{shape}-1", iterations)
     for count, iterations in ((1, 300), (256, 10)) for shape in ("unique", "sparse", "rooted")
] + [("guard_owner_record", f"0-{width}-{shape}-{kinds}", 10000)
     for width, shape in ((0, "unique"), (16, "rooted")) for kinds in (1, 5)]


TLS_ADJACENT_CASES = [("tls_adjacent", f"{count}-{shape}",
    min(iterations, {0: 1000000, 1: 200000, 8: 5000, 64: 1000, 512: 10, 4096: 1}[count]) if shape == "gaps" else iterations)
    for count, iterations in ((0, 1000000), (1, 200000), (8, 50000), (64, 10000), (512, 2000), (4096, 200))
    for shape in ("none", "one", "run", "all", "gaps", "run-gap", "excluded", "zero-live", "logical", "memory", "shuffle")]
TLS_ADJACENT_CASES += [("tls_adjacent", f"16384-{shape}", 50) for shape in ("none", "run", "shuffle")]
TLS_ADJACENT_CASES += [("tls_adjacent", f"replay-{name}", 20000) for name in ("bash", "clang", "libc", "llvm")]


PSEUDO_REBIND_CASES = [("pseudo_rebind", f"{count}-{width}-{names}-{mode}", iterations)
    for count, iterations in ((1, 5000), (64, 500), (4096, 5))
    for width in (1, 16) for names in (0, 16, 512) for mode in ("grow", "shrink")
] + [("pseudo_rebind", f"{count}-128-{names}-grow", iterations)
     for count, iterations in ((1, 1000), (64, 100), (4096, 2)) for names in (0, 16)
] + [("pseudo_rebind", f"0-0-{names}-{mode}", 10000)
     for names in (0, 16, 512) for mode in ("grow", "shrink")
] + [("pseudo_rebind", f"{count}-{width}-16-same", iterations)
     for count, iterations in ((1, 5000), (4096, 5)) for width in (1, 16)
] + [("pseudo_rebind", f"{count}-16-16-corrupt", iterations)
     for count, iterations in ((1, 5000), (4096, 5))]


MACHO_DEFINITION_CASES = [("state_encode", f"{count}-{width}-{shape}", iterations)
    for count, iterations in ((1, 5000), (32, 200), (512, 10), (4096, 2))
    for width in (1, 16, 64)
    for shape in ("defs", "skewdefs", "sparsedefs", "mixeddefs", "linkerdefs")
] + [("state_encode", f"{count}-0-defs", iterations)
     for count, iterations in ((0, 10000), (1, 5000), (32, 200), (512, 10), (4096, 2))
] + [("state_encode", f"{count}-16-{shape}", iterations)
     for count, iterations in ((1, 5000), (4096, 2))
     for shape in ("global", "import", "mixed", "copies")]


GLOBAL_BOUND_CASES = [("bounds", f"{count}-{shape}-{mode}", iterations)
    for count, iterations in ((0, 100000), (1, 50000), (8, 20000), (64, 2000), (512, 200), (4096, 20))
    for shape in ("code", "data", "bss", "excluded", "tbss", "mixed", "reverse", "sparse")
    for mode in ("symtab", "stripped")]
GLOBAL_BOUND_CASES += [("bounds", f"replay-{name}-{mode}", 5000)
    for name in ("bash", "clang", "libc", "llvm") for mode in ("symtab", "stripped")]
GLOBAL_BOUND_CASES += [("bounds", f"64-mixed-{mode}", 2000)
    for mode in ("common", "riscv", "ppc32", "ppc64", "elfv1", "arm", "tls", "lld")]


HEADER_INDEX_CASES = GLOBAL_BOUND_CASES + [("bounds", f"{count}-{shape}-headers", iterations)
    for count, iterations in ((0, 100000), (1, 50000), (8, 20000), (64, 2000), (512, 200), (4096, 20))
    for shape in ("code", "excluded", "mixed", "sparse")]
HEADER_INDEX_CASES += [("bounds", f"replay-{name}-headers", 5000) for name in ("bash", "clang", "libc", "llvm")]


HEADER_INDEX_CASES += [("bounds", f"{count}-{shape}-{mode}", iterations)
    for count, iterations in ((1, 50000), (64, 2000), (4096, 20))
    for shape in ("omitted", "late") for mode in ("symtab", "headers")]


HEADER_INDEX_CASES += [("bounds", f"native-{name}-headers", 5000) for name in ("exec", "pie", "ordered-exec", "ordered-pie")]
HEADER_INDEX_CASES += [("bounds", f"{count}-two-{mode}", iterations) for count, iterations in ((64, 2000), (4096, 20)) for mode in ("symtab", "headers")]


PSEUDO_SCOPE_RECORD_CASES = [("scope_record", f"{count}-{width}-{shape}", iterations * (4 if width == 1 else 1))
    for count, iterations in ((1, 2000), (16, 100), (256, 10), (4096, 1))
    for width in (1, 16, 64) for shape in ("unique", "shared", "duplicates", "sparse")
] + [("scope_record", f"{count}-0-unique", iterations)
     for count, iterations in ((0, 10000), (16, 1000), (4096, 10))
] + [("scope_record", f"65536-1-{shape}", 1) for shape in ("unique", "shared")]


GNU_PERMUTE_CASES = [("gnu_order", f"1-{mode}-{count}-{shape}", iterations)
    for mode in ("cached", "uncached")
    for count, iterations in ((0, 20000), (1, 20000), (7, 20000), (8, 10000),
        (32, 5000), (256, 1000), (1028, 300), (4096, 100), (16384, 30), (65536, 10))
    for shape in ("plain", "prefix", "aliases", "mixed", "disabled")]
GNU_PERMUTE_CASES += [("gnu_order", f"1-cached-{count}-ordered", iterations)
    for count, iterations in ((8, 10000), (256, 1000), (4096, 100), (65536, 10))]


SCRIPT_FILL_CASES = [("script_fill", f"{length}-{width}-fill", iterations)
    for length, iterations in ((0, 100000), (1, 100000), (8, 100000), (64, 50000), (4096, 1000), (1048576, 10))
    for width in (1, 2, 3, 4, 8, 16, 257)]
SCRIPT_FILL_CASES += [("script_fill", f"{length}-{width}-{shape}", iterations)
    for length, iterations in ((8, 1000), (4096, 100))
    for width in (1, 3, 4, 16)
    for shape in ("many", "overlap")]
SCRIPT_FILL_CASES += [("script_fill", f"{length}-{width}-{shape}", 100000)
    for length, width in ((0, 0), (8, 4), (4096, 4))
    for shape in ("none", "nobits", "outside")]
SCRIPT_FILL_CASES += [("script_fill", "4096-0-fill", 100000), ("script_fill", "8-4-scalar", 1000)]
SCRIPT_FILL_CASES += [("script_fill", f"{length}-4-{shape}", 1000)
    for length in (8, 4096) for shape in ("rel32", "rela32be", "rela64be", "rela64")]


COMDAT_PROOF_CASES = [("section_proof", f"{depth}-{count}-{mode}", iterations)
    for depth in (0, 4, 64)
    for count, iterations in ((1, 10000), (16, 1000), (1024, 150))
    for mode in ("code", "duplicate", "data", "unshared", "nodup", "plain", "external", "unwind")
    if depth != 0 or mode != "unshared"
] + [("section_proof", "0-0-code", 10000)]


AUX_RELOC_CASES = [("aux_relocs", f"{count}-{arch}-1", iterations)
    for count, iterations in ((0, 50000), (1, 50000), (4, 50000), (5, 50000), (8, 20000), (9, 20000), (32, 10000), (4096, 100), (65536, 10))
    for arch in ("rel32", "rel32be", "rela32", "rela32be", "rela64", "rela64be")]
AUX_RELOC_CASES += [("aux_relocs", f"{count}-{arch}-16", iterations)
    for count, iterations in ((1, 5000), (8, 2000), (4096, 10))
    for arch in ("rel32", "rel32be", "rela32", "rela32be")]
AUX_RELOC_CASES += [("aux_relocs", f"{count}-{arch}-1-{bad}", 1000)
    for count in (32, 65536) for arch in ("rel32", "rel32be", "rela32", "rela32be")
    for bad in ("first", "second", "last")]
AUX_RELOC_CASES += [("aux_relocs", f"0-{arch}-0", 50000)
    for arch in ("rel32", "rel32be", "rela32", "rela32be", "rela64", "rela64be")]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--argv0", help="Use this identical program-name argument for both arms")
    parser.add_argument("--suite", choices=("pdb-virtual", "pdb-info", "cardinality", "debug-names-system", "android-scan", "c3", "core", "temporal", "elf", "gdb", "rewrite", "relr", "partition", "android", "pdb-index", "name-intern", "pdb-hash", "icf-exact", "icf-retained", "base-reloc", "leb", "export-trie", "debug-names", "cu-vector", "windows", "eh-prune", "msf", "unwind-graph", "gnu-cstr", "sframe", "preview", "debug-compress", "radix", "leb-read", "codeview-replay", "fragment-live", "pdb-names", "pdb-uses", "public-update", "merge-pipeline", "export-read", "global-order", "function-names", "rel-strtab", "name-hash", "chain-build", "debug-split", "segment-order", "ar-names", "reloc-copy", "code-segments", "reloc-borrow", "pe-export-merge", "aliases", "alias-expand", "gc-rank", "c3-density", "snapshot", "flatten", "flatten-par", "coff-directives", "dyn-hash", "pe-coff-symtab", "gnu-table", "gcc-lto-scan", "codeview-crc", "global-set", "pe-image-read", "range-build", "gnu-order", "cache-ranges", "veneer-ranges", "record-hex", "pe-image-digest", "pe-pdb-groups", "pe-pdb-strings", "pe-bindings", "note-order", "code-nops", "spec-candidates", "dyn-partition", "copy-slots", "rel-compress-fields", "ledger-forget", "provider-encode", "provider-encode-system", "loader-queue", "layout-sequence", "layout-sequence-system", "elf-step", "elf-step-system", "state-map", "state-map-system", "macho-layout-sort", "macho-layout-sort-system", "gsi-parse", "resource-emit", "state-pages", "state-pages-system", "macho-state-refs", "macho-state-refs-system", "ordered-blocks", "ordered-blocks-system", "weak-owner", "resource-merge", "macho-copy-runs", "macho-copy-runs-system", "section-segments", "ordered-decode", "ordered-decode-system", "section-plan", "ordered-participants", "guard-owner-record", "tls-adjacent", "pseudo-rebind", "macho-definitions", "global-bounds", "header-indices", "pseudo-scope-record", "gnu-permute", "script-fill", "comdat-proof", "aux-relocs"), default="core")
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2:
        parser.error("rounds must be even and at least two")
    if args.output.exists():
        parser.error("output already exists; use a fresh evidence file")
    if args.cpu is not None:
        os.sched_setaffinity(0, {args.cpu})
    cases = {"pdb-virtual": PDB_VIRTUAL_CASES, "pdb-info": PDB_INFO_CASES, "cardinality": [("capacity", case, 10_000) for case in (
                 "empty", "single", "small", "medium", "large", "all-bytes", "max")],
             "core": CASES, "temporal": TEMPORAL_CASES, "elf": ELF_CASES,
             "gdb": GDB_CASES, "rewrite": REWRITE_CASES, "relr": RELR_CASES,
             "android-scan": [("scan", case, 1_000_000 if case in ("empty", "single") else 100) for case in (
                 "empty", "single", "short", "rel32", "rel64", "wide", "mixed")],
             "c3": [case for case in CASES if case[0] == "c3"],
             "partition": PARTITION_CASES, "android": ANDROID_CASES,
             "pdb-index": PDB_INDEX_CASES, "pdb-hash": PDB_HASH_CASES, "icf-exact": ICF_EXACT_CASES, "icf-retained": ICF_RETAINED_CASES, "name-intern": NAME_INTERN_CASES, "base-reloc": BASE_RELOC_CASES,
             "leb": LEB_CASES, "export-trie": EXPORT_TRIE_CASES, "debug-names": DEBUG_NAMES_CASES, "debug-names-system": [("merge_system", case, n) for _, case, n in DEBUG_NAMES_CASES], "cu-vector": CU_VECTOR_CASES,
             "windows": WINDOW_CASES, "eh-prune": PRUNE_CASES, "msf": MSF_CASES, "unwind-graph": UNWIND_GRAPH_CASES, "gnu-cstr": GNU_CSTR_CASES, "sframe": SFRAME_CASES, "preview": PREVIEW_CASES, "debug-compress": DEBUG_COMPRESS_CASES, "radix": RADIX_CASES, "leb-read": LEB_READ_CASES, "codeview-replay": CODEVIEW_REPLAY_CASES, "fragment-live": FRAGMENT_LIVE_CASES, "pdb-names": PDB_NAMES_CASES, "pdb-uses": PDB_USES_CASES, "public-update": PUBLIC_UPDATE_CASES, "merge-pipeline": MERGE_PIPELINE_CASES, "export-read": EXPORT_READ_CASES, "global-order": GLOBAL_ORDER_CASES, "function-names": FUNCTION_NAMES_CASES, "rel-strtab": REL_STRTAB_CASES, "name-hash": NAME_HASH_CASES, "chain-build": CHAIN_BUILD_CASES, "debug-split": DEBUG_SPLIT_CASES, "segment-order": SEGMENT_ORDER_CASES, "ar-names": AR_NAMES_CASES, "reloc-copy": RELOC_COPY_CASES, "code-segments": CODE_SEGMENT_CASES, "reloc-borrow": RELOC_BORROW_CASES, "pe-export-merge": PE_EXPORT_MERGE_CASES, "aliases": ALIAS_CASES, "alias-expand": ALIAS_EXPAND_CASES, "gc-rank": GC_RANK_CASES, "c3-density": C3_DENSITY_CASES, "snapshot": SNAPSHOT_CASES, "flatten": FLATTEN_CASES, "flatten-par": FLATTEN_PAR_CASES, "coff-directives": COFF_DIRECTIVE_CASES, "dyn-hash": DYN_HASH_CASES, "pe-coff-symtab": PE_COFF_SYMTAB_CASES, "gnu-table": GNU_TABLE_CASES, "gcc-lto-scan": GCC_LTO_SCAN_CASES, "codeview-crc": CODEVIEW_CRC_CASES, "global-set": GLOBAL_SET_CASES, "pe-image-read": PE_IMAGE_READ_CASES, "range-build": RANGE_BUILD_CASES, "gnu-order": GNU_ORDER_CASES, "cache-ranges": CACHE_RANGE_CASES, "veneer-ranges": VENEER_RANGE_CASES, "record-hex": RECORD_HEX_CASES, "pe-image-digest": PE_IMAGE_DIGEST_CASES, "pe-pdb-groups": PE_PDB_GROUP_CASES, "pe-pdb-strings": PE_PDB_STRING_CASES, "pe-bindings": PE_BINDING_CASES, "note-order": NOTE_ORDER_CASES, "code-nops": CODE_NOP_CASES, "spec-candidates": SPEC_CANDIDATE_CASES, "dyn-partition": DYN_PARTITION_CASES, "copy-slots": COPY_SLOT_CASES, "rel-compress-fields": REL_COMPRESS_FIELD_CASES, "ledger-forget": LEDGER_FORGET_CASES, "provider-encode": PROVIDER_ENCODE_CASES, "provider-encode-system": PROVIDER_SYSTEM_CASES, "loader-queue": LOADER_QUEUE_CASES, "layout-sequence": LAYOUT_SEQUENCE_CASES, "layout-sequence-system": LAYOUT_SEQUENCE_SYSTEM_CASES, "elf-step": ELF_STEP_CASES, "elf-step-system": ELF_STEP_SYSTEM_CASES, "state-map": STATE_MAP_CASES, "state-map-system": STATE_MAP_SYSTEM_CASES, "macho-layout-sort": MACHO_LAYOUT_SORT_CASES, "macho-layout-sort-system": MACHO_LAYOUT_SORT_SYSTEM_CASES, "gsi-parse": GSI_PARSE_CASES, "resource-emit": RESOURCE_EMIT_CASES, "state-pages": STATE_PAGE_CASES, "state-pages-system": STATE_PAGE_SYSTEM_CASES, "macho-state-refs": MACHO_STATE_REF_CASES, "macho-state-refs-system": MACHO_STATE_REF_SYSTEM_CASES, "ordered-blocks": ORDERED_BLOCK_CASES, "ordered-blocks-system": ORDERED_BLOCK_SYSTEM_CASES, "weak-owner": WEAK_OWNER_CASES, "resource-merge": RESOURCE_MERGE_CASES, "macho-copy-runs": MACHO_COPY_RUN_CASES, "macho-copy-runs-system": MACHO_COPY_RUN_SYSTEM_CASES, "section-segments": SECTION_SEGMENT_CASES, "ordered-decode": ORDERED_DECODE_CASES, "ordered-decode-system": ORDERED_DECODE_SYSTEM_CASES, "section-plan": SECTION_PLAN_CASES, "ordered-participants": ORDERED_PARTICIPANT_CASES, "guard-owner-record": GUARD_OWNER_RECORD_CASES, "tls-adjacent": TLS_ADJACENT_CASES, "pseudo-rebind": PSEUDO_REBIND_CASES, "macho-definitions": MACHO_DEFINITION_CASES, "global-bounds": GLOBAL_BOUND_CASES, "header-indices": HEADER_INDEX_CASES, "pseudo-scope-record": PSEUDO_SCOPE_RECORD_CASES, "gnu-permute": GNU_PERMUTE_CASES, "script-fill": SCRIPT_FILL_CASES, "comdat-proof": COMDAT_PROOF_CASES, "aux-relocs": AUX_RELOC_CASES}[args.suite]
    names = sorted({name for name, _, _ in cases})
    binaries = {
        arm: {name: (directory / name).resolve() for name in names}
        for arm, directory in (("A", args.before), ("B", args.after))
    }
    report = {
        "host": platform.platform(),
        "affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "rustc": subprocess.check_output(["rustc", "-Vv"], text=True),
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "binaries": {
            arm: {name: {"path": str(path), "sha256": sha256(path)} for name, path in paths.items()}
            for arm, paths in binaries.items()
        },
        "rounds": args.rounds,
        "suite": args.suite,
        "argv0": args.argv0,
        "cases": [],
    }
    for name, case, iterations in cases:
        samples = {"A": [], "B": []}
        orders = balanced_pair_orders(args.rounds, f"component-audit:{name}:{case}")
        identity = None
        for order in orders:
            for arm in order:
                sample = json.loads(subprocess.check_output(
                    [str(binaries[arm][name]) if args.argv0 is None else args.argv0, case, str(iterations)],
                    executable=str(binaries[arm][name]), text=True
                ))
                samples[arm].append(sample.pop("ns") / iterations)
                if identity is not None and identity != sample:
                    raise RuntimeError(f"output mismatch in {name}:{case}: {identity} != {sample}")
                identity = sample
        ratio = paired_ratio(samples["A"], samples["B"])
        report["cases"].append({
            "bench": name, "case": case, "identity": identity, "orders": orders,
            "ns_per_op": samples, "after_over_before_95ci": ratio,
        })
        print(f"{name}:{case} {statistics.median(samples['A']):.0f} -> "
              f"{statistics.median(samples['B']):.0f} ns/op; "
              f"B/A={ratio[0]:.4f} [95% {ratio[1]:.4f}, {ratio[2]:.4f}]", flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
