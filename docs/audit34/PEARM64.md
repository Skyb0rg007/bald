# Audit 34 — PE/COFF ARM64 (PEARM64)

Round 9. Deep dive on ARM64 PE/COFF images (`aarch64-pc-windows-msvc`
through lld-link, `aarch64-w64-mingw32` through `ld.lld -m arm64pe`)
against LLD 23.1.1 (`target/reference-lld/*/lld-link`, `ld.lld`), comparing
`llvm-readobj --file-headers --sections --coff-imports --coff-basereloc
--coff-load-config --coff-tls-directory --unwind` and `llvm-objdump -d`
output of clang 18 / llvm-mc 18 objects. Nothing was run (no Windows ARM64
runtime). Several findings are machine-independent; they were found here
and are noted as such.

| ID | Title | Severity | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-PEARM64-01 | Every `/guard:` option accumulates (`/guard:cf /guard:ehcont` gives CF+longjmp+ehcont, `/guard:cf /guard:noehcont` keeps CF); lld-link 23 (and 18) read only the last `/guard:` (`getLastArg`), each starting from guard off (`GuardFlags` 0x400500 and 0x100). Machine-independent | wrong-output | crates/bald-args-pe-options/src/pe.rs (`"guard"` arm) | crates/bald-args/tests/audit34_pearm64.rs::a34_pearm64_01_only_the_last_guard_option_counts | fixed |
| A34-PEARM64-02 | A user `/merge:` that conflicts with a default merge other than `.bss=.data` (`/merge:.xdata=.pdata`, `.idata`, `.edata`, `.didat`, `.00cfg`, MinGW `.CRT`/`.ctors`/`.dtors`) is silent; lld-link 23 warns "`.xdata=.rdata: already merged into .pdata`" for each. Machine-independent | wrong-output (missing diagnostic) | crates/bald-pe-section-placement/src/merge.rs `apply` | crates/bald-pe-section-placement/tests/audit34_pearm64.rs::a34_pearm64_02_conflicting_default_merges_warn | fixed |
| A34-PEARM64-03 | Without GC (`/opt:noref`, `/debug`, MinGW default) an import member loaded only for `__imp_x` gets no thunk; LLD 23 marks every loaded member's thunk live when GC is off (`thunkLive = !doGC`), so `.text` ends with `adrp x16; ldr x16, [slot]; br x16`. Machine-independent | wrong-output (code layout) | crates/bald-pe-write-symbols/src/imports.rs `plan` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_03_unreferenced_import_thunks_are_kept_without_gc | failing |
| A34-PEARM64-04 | ARM64 `/delayload` code is bald's own: load thunks through x16, resolver `sub sp,#0xd0; str x30` with no frame record (0x78 bytes); LLD 23 thunks use x17 and `tailMergeARM64` opens `stp x29,x30,[sp,#-0xe0]!; mov x29,sp` (`mov x1,x17`, helper via x2; 0x74 bytes). ARM64 counterpart of A34-LLDLINKOPTS-14 | wrong-output (code bytes) | crates/bald-pe-import/src/delay/arm64.rs `resolver`/`thunk` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_04_arm64_delay_load_code_is_lld_tail_merge | failing |
| A34-PEARM64-05 | Delay-load tables are laid out per DLL (handle, IAT; INT, hint/names, DLL name padded to 8); LLD 23 groups each kind across DLLs (all handles then all IATs in `.data`; all INTs, all hint/names, all DLL names unpadded in `.rdata`). Machine-independent | wrong-output (loader-visible table layout) | crates/bald-pe-import/src/delay.rs `plan` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_05_delay_load_tables_are_grouped_by_kind | failing |
| A34-PEARM64-06 | `/guard:cf` 16-aligns only chunks `.gfids$y`/relocations name; LLD 23 aligns every `addressTakenSyms` chunk, which also includes the entry point, exported functions and address-taken import thunks (GuardFidTable 0x...10/20/30 vs bald 0x...0C/10/14). Residual of A34-LLDLINKOPTS-02 | wrong-output (code layout) | crates/bald-pe-section-placement/src/guard.rs `aligned`; crates/bald-pe-write-prepare/src/synthetics.rs `reserve_import_thunks` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_06_cfg_aligns_entry_exports_and_thunks | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-PEARM64-07 | The import block (Import Directory first) is 8-aligned as a whole; LLD 23's `ImportDirectoryChunk` is 4-aligned, so after an export directory ending at 4 mod 8 the directory (ImportTableRVA 0x2054 vs 0x2058) and the IAT move. Machine-independent | wrong-output (Import Directory RVA) | crates/bald-pe-write-prepare/src/synthetics.rs `add_idata_section` / bald-pe-import `plan` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_07_import_directory_is_four_byte_aligned | failing |
| A34-PEARM64-08 | ARM64 range thunks: once a section needs thunks, LLD 23 treats every branch within `margin` (100 KiB, doubling per pass) of its range limit as out of range, so in-range TBZ/TBNZ (±32 KiB) and near CBZ/B.cond go through thunks and thunks are reused only within that margin; bald thunks only branches that are out of range (`tbz near` direct, `.text` 0x110024 vs 0x110030). Converse of A34-COFFIN-20 | wrong-output (code layout) | crates/bald-pe-range-thunks/src/lib.rs `sites`/`place` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_08_range_thunk_pass_uses_lld_margin | failing |
| A34-PEARM64-09 | MinGW narrow auto-import warning ends at "(only 32 bits wide)"; LLD 23 adds "; this can fail at runtime depending on memory layout". Machine-independent | wrong-output (diagnostic text) | crates/bald-pe-image-relocations/src/pseudo_reloc.rs | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_09_narrow_pseudo_relocation_warning_is_lld_text | fixed (one-line text change; the test fails on the shared pre-fix binary, the bald binary was not rebuilt from this worktree) |
| A34-PEARM64-10 | Import-library descriptor, null-descriptor and null-thunk objects (lld-link `/implib`, `ld.lld --out-implib`) carry COFF Characteristics 0x20 (LARGE_ADDRESS_AWARE) on ARM64/x64; LLVM's `ObjectFactory` writes 0 for 64-bit machines | wrong-output (import-library bytes) | crates/bald-pe-implib/src/descriptor.rs `object` | crates/bald-pe-implib/tests/audit34_pearm64.rs::a34_pearm64_10_import_library_objects_have_no_characteristics | failing |
| A34-PEARM64-11 | The `__IMPORT_DESCRIPTOR_<dll>` object has empty `.idata$4`/`.idata$5` sections with STATIC symbols (4 sections, 432 bytes); LLVM writes only `.idata$2` and `.idata$6` and names `.idata$4`/`.idata$5` with undefined `IMAGE_SYM_CLASS_SECTION` symbols (352 bytes) | wrong-output (import-library bytes) | crates/bald-pe-implib/src/descriptor.rs `members` (`anchor`) | crates/bald-pe-implib/tests/audit34_pearm64.rs::a34_pearm64_11_import_descriptor_names_idata4_and_idata5_by_section_symbols | failing |
| A34-PEARM64-12 | Image COFF string table (MinGW, `/debug:dwarf`/`symtab`) holds one string per long name in symbol order; LLD 23 uses LLVM's `StringTableBuilder`: suffix names merged into longer ones and strings ordered by reversed name (59 vs 71 bytes for five symbols). Machine-independent; A34-LLDLINKOPTS-12 covered only where section names go | wrong-output (string-table layout) | crates/bald-pe-coff-symtab/src/lib.rs `append` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_12_image_string_table_merges_tails | failing |
| A34-PEARM64-13 | Ambiguous CRT mains are silent: lld-link 23 warns "found main and WinMain; defaulting to /subsystem:console" (`inferSubsystem`) and "found both wmain and main; using latter" (`findDefaultEntry`); bald infers the same subsystem and entry without either warning. Machine-independent | wrong-output (missing diagnostics) | crates/bald-pe-driver-load/src/lib.rs (default entry) / crates/bald-pe-driver-entry/src/lib.rs `infer_subsystem` | crates/bald/tests/audit34_pearm64.rs::a34_pearm64_13_ambiguous_mains_warn | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Verification: each failing test fails on the shared pre-fix binary
(`/home/user/bald`, `cargo test -p bald --test audit34_pearm64`) for the
stated reason, and its expectation was checked against LLD 23.1.1 with the
same inputs (lld-link and `ld.lld -m arm64pe`; -01 also against lld-link
18). -01 and -02 are fixed with unit tests passing; -09 is a one-line text
fix whose e2e test was run only against the pre-fix binary.

Clean (no divergence found against LLD 23): every ARM64 relocation type
end to end (PAGEBASE_REL21 and REL21 with byte addends, PAGEOFFSET_12A,
PAGEOFFSET_12L with every scale: b/h/s/d/q and 128-bit `str q`, `ldrsw`,
`ldrsh`, `ldrsb`, `prfm`, embedded scaled addends, the misaligned-offset
error; SECREL_HIGH12A/LOW12A/LOW12L incl. q and addends crossing 4 KiB;
BRANCH26/19/14; ADDR32 (no base relocation, as LLD), ADDR32NB, ADDR64
(DIR64), REL32, SECREL, SECTION, `__ImageBase` in every form); import
thunk bytes; `.pdata` sorting after `/order`, `/opt:icf`, `/opt:ref`,
`/merge:.pdata=.rdata|.text` and with range thunks (no `.pdata` for
thunks, as LLD); SEH (`__C_specific_handler`, also imported) and C++ EH
(`__CxxFrameHandler3`, `/guard:ehcont` tables) unwind data, packed and
unpacked; TLS (`_tls_used`, `_tls_index`, x18 TEB access, TLS directory
alignment); load config and `/guard:cf`/`longjmp`/`ehcont` tables and
flags (apart from -01, -06); `/fixed` and `/dynamicbase:no` refusal,
`/base`, default image bases, `/largeaddressaware:no`, `/highentropyva`,
`/functionpadmin`, `/cetcompat`, subsystem/OS versions; clean refusal of
ARM64EC/ARM64X objects, import libraries and `/machine:arm64ec|arm64x`;
malformed relocations (offset past the section, symbol index past the
table: errors, no panics); MinGW `ld.lld -m arm64pe` C and C++ (clang
`aarch64-w64-mingw32`) with `--gc-sections`, `--icf=all`, `-shared`,
`--export-all-symbols`, DWARF, auto-import pseudo relocations (ADDR64,
ADDR32/REL32 with the narrow warning, PAGEBASE refusal); import-library
short members.

Not counted: ARM64 code padding is `brk #1` where LLD 23 writes zeros
(deliberate, `bald-pe-write-image` `fill_code_padding`; never executed);
out-of-range ADR/ADRP are refused where LLD 23 silently truncates; range
thunks to absolute symbols load the address with `movz/movk` where LLD's
`adrp` wraps (documented); unused thunk islands for branches into another
output section (`.text` -> `.text2`, all in range) are the A34-COFFIN-20
over-estimate again; LLD 23 MinGW links each C++ `.xdata$fn` chunk twice
without `--gc-sections` (an LLD quirk, also on x64); PDB internals
(module streams for objects without debug info, stream numbering, globals
record order) differ from LLD but only inside the PDB; lld-link
`/order` missing-symbol and auto-import refusal texts; an empty input
`.data` listed after merged `.bss` in `/map`.
