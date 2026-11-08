# Audit 34 — BINFMT (binary-format readers and encoders)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-BINFMT-01 | Input transcoders copy every section separately, so aliased section headers multiply the arena image (n headers x m bytes); ELF32 widening and the big-endian ELF64 library image | unbounded-allocation | crates/bald-input-elf32/src/lib.rs:widen_in; crates/bald-input-be64/src/lib.rs:partial | crates/bald-input-elf32/tests/audit34_amplification.rs::aliased_sections_do_not_multiply_the_widened_image; crates/bald-input-be64/tests/audit34_amplification.rs::aliased_library_sections_do_not_multiply_the_partial_image | fixed (shared conversion-compatible aliases; linear allocation bound for incompatible overlaps) |
| A34-BINFMT-02 | Incremental Mach-O LC_FUNCTION_STARTS ULEB reader shifts past 63 bits (debug panic, release wraps) and drops tenth-byte payload bits | crash | crates/bald-macho-incr-linkedit/src/linkedit.rs:decode_uleb | crates/bald-macho-incr-linkedit/src/linkedit.rs::tests::function_start_uleb_rejects_encodings_wider_than_u64 | fixed |

## Areas checked and found clean

LEB128 (shared reader/writer, CREL, export trie, eh_frame, DWARF, APS2,
bitstream VBR), SHA-256 (lengths 0..300 vs hashlib, SHA-NI vs scalar),
SysV/GNU hash, RELR encoders, CREL decoder, chained-fixup bit layouts and
import formats, export-trie encoder/decoder, ar (GNU/BSD/thin/nested thin,
`ar P` paths, short `__.SYMDEF`), COFF objects/archives/short imports,
`.drectve` tokenizing, Mach-O fat and load commands, irsymtab (vs llvm-nm),
SFrame merge (vs GNU ld 2.42, final and `-r`), MSF reader/FPM layout, CTF
wire layouts, ELF32 compressed-debug REL addends (zlib/zstd), TBD v1-v5.
Mutation fuzzing (~25M inputs across 18 entry points) found no panics,
hangs or runaway allocations beyond A34-BINFMT-01.
