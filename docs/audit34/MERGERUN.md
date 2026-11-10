# Audit 34 — SHF_MERGE run-time correctness (MERGERUN)

Round 14 strict criteria (Round 10 rules: only run-time divergences (A),
linker crashes (B), output a real consumer rejects or misreads (C) and
refused valid links (D) are filed).

Method: generated programs whose code and data reach merged strings and
constants through section symbols with addends (middle of a string, the
byte before a piece), local and global symbols, the GOT (`GOTPCRELX`) and
data words; entry sizes 1/2/4/8/16/32, section alignment above the entry
size, embedded NULs, identically filled sections under different names,
custom names, globals with copy relocations from a shared library. Each
program prints every string/constant read through every reference with an
alignment check and is compared with the generator's expectation and with
GNU ld 2.44 (Ubuntu cross binutils) and LLD 23.1.1. x86-64 natively (glibc;
non-PIE, PIE, static, static-PIE, shared library + executable, RELR,
`--gc-sections`, `--icf=all`, `-O2`, `--emit-relocs`, `INSERT` scripts
placing merge inputs in other output sections and mixing them with data
commands and symbols, the link cache across edits, 256+ section
whole-section dedup with live/dead twins), and freestanding static programs
built by clang 18 / GCC 13 for i386, AArch64, RISC-V 64, ARM, ppc64le and
s390x run under qemu-user (also `-fdata-sections` GCC output with 900+
string sections, `-r` outputs of every linker linked again by every
linker). Mach-O x86_64/arm64 `__cstring`/`__literal4/8/16` (addends,
ADRP/ADD and LEA addends, `-r`, `-dead_strip`, `--icf=all`) compared with
ld64.lld through MACHOSEM's dyld-semantics evaluator. PE `.rdata` comdat
strings with addends (`/opt:icf`, `/opt:lldtailmerge`) run under wine.

Tests: `crates/bald/tests/audit34_mergerun.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-MERGERUN-01 | ld.lld-mode `--emit-relocs`: an output section filled only by `SHF_MERGE` inputs (`.rodata` from `.rodata.str1.1`/`.rodata.cst8`) gets no section symbol, so every kept record into it names `STN_UNDEF` with the in-section offset as addend (S + A is not the linked address); LLD 23.1.1 and GNU ld 2.44 name `.rodata`/the local. Rebasing consumers (Linux x86 `relocs`, which skips `STN_UNDEF` records) leave those pointers unrelocated. Regression from 5859016e5e (A34-SYMVAL-10 repair) | C | wrong-output (relocation records) | crates/bald-layout-assign-relocs/src/lib.rs `build`, `named_sec` (`!lld \|\| osec.inputs.any()` ignores merge content) | `a34_mergerun_01_lld_emit_relocs_into_merge_only_section_name_the_section` | fixed ([verification](round14-2026-11-10/README.md)) |

Not repaired: the fix (also name sections that some `FragMap` targets) is a
few lines, but it cannot be verified from a worktree without building bald.

## A34-BERUN-01 in a release build (reasoning only)

`scan_merge_sections` keys whole-section aliases by `output_name(raw)`
(`.rodata`), while ld.lld-mode `-r` names output sections by the raw input
name, so `.rodata.f1.str1.1` becomes an alias of an identically filled
`.rodata.f0.str1.1`. Without the debug assertion, `finish` builds the alias
`FragMap` with the alias's own output section and the representative's
fragment table: fragment interning is per output name, so the alias
contributes no bytes to its own output section, and its fragment offsets are
those of the representative's section. Every symbol and relocation into the
alias then resolves to `<alias output section> + <offset in the other
section>`: past the end of an empty (or smaller) output section, or onto an
unrelated string of the same section when it has other members. A release
`-r` therefore links silently and the relinked program reads the wrong
bytes (category A); BERUN-01's own test (which runs the relinked program
and expects `same` 300 times) would fail on its output, not on a panic.
Final links are not affected: there the scan's key and the output name agree
(both come from `output_name`, `scripted_orphan_name` only differs for
`.s*`/`.g*` names whose `output_name` is their own name), and script-placed
merge inputs take `bald-layout-script-merge`, which has no whole-section
alias.

## Seen, not counted

- GNU ld 2.44 merges writable `SHF_MERGE` sections (`"awMS"`, `"awM"`):
  two objects' identical writable strings become one, and a store through
  one is seen through the other. bald's GNU mode copies them unmerged
  (`bald-merge-eligibility`: writable and TLS sections are never merged);
  `SHF_MERGE` only permits merging, and LLD 23 refuses such sections, as
  bald's ld.lld mode does.
- GNU-mode `INSERT AFTER .data.rel.ro` of a section with an inner
  `. = ALIGN(16)` fails "INSERT addresses and program headers do not
  settle" (GNU ld 2.44 links it): the A34-SCRIPTRUN-05 settle loop, which
  still reproduces with its own repro.
- Pointer identity only: bald does not tail-merge strings (GNU always does;
  LLD at `-O2`; lld-link `/opt:lldtailmerge`), `--unique=.rodata.str1.1`
  in GNU mode still merges two identical inputs into `.rodata` (GNU keeps
  each in its own section), and GNU-mode `.srodata.a`/`.srodata.b` orphans
  are one `.srodata` (GNU keeps both names). Contents read through every
  reference are the same.
- Stack note: GNU-mode `-r` of an object without
  `.note.GNU-stack` writes an executable-stack note, so LLD 23 refuses the
  final link; Ubuntu GNU ld 2.44 writes a non-executable one (known
  distribution-default difference, see the GNU-stack notes of earlier
  rounds).
- References: LLD 23.1.1 final links with `--unique` segfault at run time;
  GNU ld and LLD differ (layout) for PC-relative section-symbol relocations
  whose addend lands in the previous piece, which no compiler emits.

## Areas checked and clean

About 1,000 generated ELF programs (x86-64 native ≈450 across the option
matrix; ≈550 on the cross targets, each linked by all four linkers, ≈130 of
them also as `-r` pipelines of 16 linker pairs), 320 Mach-O links and the PE
wine runs gave the expected contents
for every reference in both personalities, apart from A34-MERGERUN-01 and
the known A34-BERUN-01 panic (every ld.lld-mode `-r` of the 256+ section
programs). In particular clean: section symbol + addend into string middles
and the byte before a piece; implicit addends (i386, ARM REL); AArch64
ADRP/ADD, RISC-V PCREL_HI20/LO12 (with gp relaxation), ppc64le TOC16,
s390x LARL, ARM MOVW/MOVT addends; GOTPCRELX relaxation to merged locals;
copy-relocated globals in a library's merge sections and `gs+2` dynamic
relocations; mixed alignments (a 16-aligned reference never folded onto a
4-aligned copy); entsize 2/4 strings whose byte suffixes are not unit
suffixes; relocations inside merge sections (not merged); non-NUL-terminated
string sections (refused like LLD; GNU copies them); whole-section dedup with
dead representatives under `--gc-sections`; ICF never folding functions
whose identical strings sit in different output sections; script symbols
around merged inputs; link-cache relinks after editing a merged object.
