# Audit 34 — SCALE: boundary and scale behaviour

Round 7. Deterministic, generated (assembler / Python / llvm-mc) inputs at
format limits and at scale, linked by bald in both personalities and by the
references: GNU ld 2.42 (x86-64 host) and 2.44 (i686, arm, riscv cross),
LLD 23.1.1 (`ld.lld`, `ld64.lld`, `lld-link`, `wasm-ld`). Timings are from
the shared debug `bald` build against release references, so slowdowns are
reported by their growth (time for k-times the input), not by absolute time.
Tests are in `crates/bald/tests/audit34_scale.rs`.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-SCALE-01 | With the default incremental cache, a file that feeds many executable output sections (`--unique=*`, 80k sections) links in O(N^2): 8x the sections takes ~19x as long (40k functions 4.5 s; 160k 60 s, 14x GNU ld 2.42); `BALD_CACHE=0` is linear | quadratic slowdown | `crates/bald-output-code-fill/src/lib.rs` `FileFill::add` (linear `extents.iter_mut().find` per contribution) | `a34_scale_01_unique_output_sections_code_fill_is_linear` | failing |
| A34-SCALE-02 | A linker script naming N output sections links in O(N^2) in both personalities (4x the script takes ~12x as long; 20k sections 17 s vs GNU ld 2.42 0.31 s) because `Sections::output(name)` scans every command and per-section passes call it | quadratic slowdown | `crates/bald-script-sections/src/lib.rs` `Sections::output` (callers include `bald-elf-finish-resolution` `resolution::run`, `bald-layout-segments` `validate_section_addresses`) | `a34_scale_02_script_output_section_lookup_is_linear` | failing |
| A34-SCALE-03 | Mach-O: output sections within a segment group are sorted by name, so with 256 `__DATA,__dN` sections a symbol in input section 101 (`__d99`) lands in output section 257 and the link is refused ("section number exceeds u8"); ld64.lld 23 keeps input order and links it | wrong-decision (valid link refused) | `crates/bald-macho-layout/src/lib.rs` (output-section `order.sort_by_key` on `sectname`); refusal in `crates/bald-macho-write/src/lib.rs` `output_section_number` | `a34_scale_03_macho_section_order_keeps_symbols_below_256` | failing |
| A34-SCALE-04 | riscv32: a `jal` (and `beq`) whose displacement fits only modulo 2^32 (from 0xfffff000 to 0x1000) is accepted in both personalities; GNU ld 2.44 and LLD 23 report `R_RISCV_JAL` out of range | wrong-decision (out-of-range branch accepted, low) | `crates/bald-output-apply-riscv64/src/lib.rs` `relative_branch` (RV32 value truncated to `i32` before the range check) | `a34_scale_04_riscv32_jal_across_the_address_space_top_is_out_of_range` | failing |
| A34-SCALE-05 | ELF64 relocatable objects larger than 4 GiB - 2 bytes (contents past offset 4 GiB, a sparse file) are refused in both personalities ("ELF object exceeds the supported 4294967294-byte size limit"); GNU ld 2.42 and LLD 23 link them | wrong-decision (valid link refused) | `crates/bald-input-parse/src/lib.rs` `parse_headers`; `crates/bald-input-scan/src/lib.rs` (`u32` parser IDs) | `a34_scale_05_elf_object_larger_than_4_gib_links` | failing |
| A34-SCALE-06 | GNU mode: `-shared` output with more than 65,279 sections is written with `.dynsym` entries whose `st_shndx` is `SHN_XINDEX` and no extended-index table for `.dynsym`; GNU ld 2.42 refuses ("nonrepresentable section on output"). LLD 23 writes the same malformed `.dynsym`, so only the GNU personality is asserted | wrong-decision / malformed output (low) | `crates/bald-output-dyn-symbols/src/lib.rs` (`sec_shndx`) | `a34_scale_06_gnu_shared_output_with_xindex_dynamic_symbols` | failing |
| A34-SCALE-07 | GNU mode: `.ctors.N`/`.dtors.N` with N above 2^64 - 1 got no `SORT_BY_INIT_PRIORITY` priority (its `u64` parse failed) and sorted by name; GNU ld's `strtoul` saturates, giving priority 65536 like `.ctors.18446744073709551615`, so constructors ran in a different order | wrong-output (constructor order, low) | `crates/bald-layout-script-input-order/src/lib.rs` `init_priority_of` | `crates/bald-layout-script-input-order/tests/audit34_scale.rs::ctors_priority_saturates_like_strtoul` | fixed |
| A34-SCALE-08 | N `--wrap` options link in O(N x globals) in both personalities (5k/10k/20k wraps: 0.84/3.6/10 s GNU mode, 1.1/4.5/16.7 s ld.lld mode; GNU ld 2.42 0.07 s and LLD 23 0.06 s at 20k): wrapped spellings are matched by a linear scan per global | quadratic slowdown | `crates/bald-name-routes/src/lib.rs` `Routes::{sampled, find}` (callers `bald-resolve-shards` `resolve_phase1`, `bald-resolve-wrap-metadata` `real_references`) | `crates/bald-name-routes/tests/audit34_scale.rs::many_routes_are_looked_up_without_scanning_them_all` | fixed (rows sorted, binary search; whole-link time not re-measured, the shared binary predates the fix) |

## Checked and clean

- ELF inputs with 80k–320k sections (`SHN_XINDEX`, `.symtab_shndx`,
  `e_shnum`/`e_shstrndx` escapes) in final links, `--gc-sections`,
  `--icf=all`, `-shared`, `--emit-relocs`; `--unique=*` outputs with 80k
  sections (escapes and `.symtab_shndx` written correctly; symbol values match
  GNU ld).
- 100k COMDAT groups twice over (2M relocations) in final links and `-r`
  (relinked output identical to the references' `-r` relinked).
- 1 MiB symbol names and 64 KiB section names (ELF, Mach-O, COFF).
- `--start-group` with 1,000 archives in worst-case order; a 100k-member
  archive in reverse dependency order (LLD 23 overflows its stack; GNU ld is
  quadratic; bald is fast in both personalities); 20k objects via a response
  file; 2,000 `DT_NEEDED` libraries, with and without `--as-needed`; archives
  whose members lie past 4 GiB (`/SYM64/`).
- 300k dynamic symbols with `--hash-style=gnu|sysv|both` (lookups checked
  with `dlsym` at run time); 20k-entry version scripts and dynamic lists;
  40k-entry `--symbol-ordering-file` and `--retain-symbols-file`.
- 100k FDEs with `--eh-frame-hdr` (sorted table, counts match).
- NOBITS: two 2.25 GiB sections, a single 5 GiB section, a 3.5 GiB i386
  `.bss`; a 2.25 GiB PROGBITS output section (data past 2 GiB lands at the
  right offset).
- 32-bit edges (i386, arm, riscv32): sections ending exactly at 2^32 are
  accepted, one byte more is refused like GNU ld 2.44 and LLD 23 (including
  NOBITS and empty sections at 2^32); `tend = .` after such a section is 0 as
  in GNU ld; i386 `call`/`jmp` across the top wrap like both references.
  (GNU ld 2.44 riscv32 silently accepts a section that wraps the address
  space; LLD and bald refuse it — not counted.)
- 10k alternating-flag output sections → 10k `PT_LOAD` (matches LLD 23).
- Mach-O: 300k relocations, 200k symbols, a 100k-entry export trie, 1M
  symbols (same export trie as ld64.lld 23); inputs with more than 255
  sections whose symbols' `n_sect` wraps are refused like ld64.lld.
- PE/COFF: 65,535 exports (same table as lld-link 23; 65,536 refused like
  lld-link), 2,000 DLLs × 20 imports (same import directory), 205k base
  relocations (byte-identical `.reloc`), 70k output sections refused (lld-link
  23 writes a truncated `NumberOfSections`).
- Wasm: 100k functions and data segments (identical to wasm-ld 23 except the
  module name); the `-r` differences seen are the ones WASM.md already lists.
- Exact `SHN_LORESERVE` boundary: `--unique=*` outputs with 65,273–65,288
  sections (`e_shnum` escape from 0xff00 on, `e_shstrndx` escape, symbols in
  sections 0xff00+ via `.symtab_shndx`) match GNU ld symbol for symbol;
  `--emit-relocs` with 160k output sections (80k relocation sections) has
  the same relocations as GNU ld.
- `SHN_XINDEX` through the ELF32 and big-endian transcoders: i386, ppc32 and
  s390x objects with 80k sections in final, `--unique=*` and `-r` links.
- A 20k-member thin archive with 200-byte member names.
- 300k mergeable strings with suffix pointers: every pointer reads back its
  string in both personalities (bald never tail-merges, so `.rodata` is
  larger than GNU ld's or LLD `-O2`'s; size only, not counted).
- A 3 GiB TLS block: `R_X86_64_TPOFF32` overflow refused like both
  references; `TPOFF64` values match.
- 20k `--export-dynamic-symbol`, `--require-defined`, `-y`, `--defsym`, `-u`;
  40k-edge `--call-graph-ordering-file`; 20k chained version nodes.
- Mach-O 100k-entry `-exported_symbols_list`, `-unexported_symbols_list`
  and `-order_file` (same order and export trie as ld64.lld 23).
- PE: 32k `/EXPORT:` directives in `.drectve`, `/order`; MinGW
  `--export-all-symbols` with 64k exports, and 66k refused like GNU ld.
