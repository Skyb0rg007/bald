# Audit 34 (round 14) — full ld.lld-mode linker scripts, run (LLDSCRIPTRUN)

Round 14 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed. Every value the programs observe is printed and compared
individually with the same program linked by LLD 23.1.1.

Method: two generators of full `-T` scripts (the script replaces the
layout), bald run as `ld.lld`.

- Firmware style, freestanding (clang; x86-64, AArch64, RISC-V 64,
  ARMv7/Thumb-2, ppc64le; run natively / under qemu-user as static Linux
  executables): `MEMORY` (ROM/RAM/RAM2/RAMB, `REGION_ALIAS`) with
  `> RAM AT> ROM`, or `. = addr` with `AT(...)`; optional `PHDRS` (PT_PHDR,
  `FILEHDR PHDRS`, explicit `FLAGS`, PT_TLS, PT_GNU_STACK) with `:phdr`
  assignments; `.ramtext` code copied to RAM; `.tdata`/`.tbss` in RAM;
  `OVERLAY` with `NOCROSSREFS AT(...)`; `NOLOAD` `.bss`/`.noinit`;
  tables sorted with `SORT_BY_NAME`/`SORT_BY_ALIGNMENT` (nested),
  `SORT_BY_INIT_PRIORITY`, `SORT_NONE`; `.init_array`/`.ctors`/
  `.ctors.NNNNN` mixes walked by the startup; `PROVIDE`/`PROVIDE_HIDDEN`,
  `ASSERT`, `DEFINED`, `ALIGN(CONSTANT(MAXPAGESIZE))`, `SEGMENT_START`,
  data commands storing `ADDR`/`SIZEOF`/`ALIGNOF`/`LENGTH`/`ORIGIN`,
  `FILL` and `=fill` gaps read byte by byte, `/DISCARD/`; `--gc-sections`,
  `--icf=all`, `-z separate-code`/`noseparate-code`/
  `separate-loadable-segments`, `--no-rosegment`, `-z norelro`,
  `--image-base`, `--sort-section=alignment`. The startup emulates a loader
  by physical address (every PT_LOAD's bytes at `p_paddr`), copies `.data`,
  `.tdata`, `.ramtext`, `.fast` from their `LOADADDR`s, zeroes `.bss`, sets
  up TLS from PT_TLS with each ABI's thread-pointer rule, runs
  `.init_array`, and prints every script symbol, table entry, data value,
  TLS value, constructor order and filler byte.
- Linux user-space style (g++ with glibc; x86-64 native, AArch64 and
  RISC-V 64 under qemu): scripts in the shape of GNU's default (`.interp`
  ... `.rela.dyn` with `__rela_iplt_*`, `.relr.dyn`, `.plt.sec`, ONLY_IF_RO/
  ONLY_IF_RW `.eh_frame`, `DATA_SEGMENT_ALIGN`/`RELRO_END`/`END` or plain
  `ALIGN`s, `.tdata`/`.tbss` before or after `.dynamic`, `EXCLUDE_FILE`
  crtbegin/crtend `.ctors`, custom start/stop sections, optional PHDRS with
  PT_INTERP/PT_DYNAMIC/PT_GNU_EH_FRAME/PT_GNU_RELRO) for PIE, non-PIE,
  static and static-PIE C++ programs, plus a scripted shared library
  (`DT_NEEDED`) and a `dlopen`ed one: constructor/destructor order,
  `init_priority`, TLS (initial-exec and dynamic), `thread_local`
  `std::string`, exceptions thrown and caught in the program and in the
  library, virtual calls, start/stop tables, `-z now`/`norelro`,
  `pack-relative-relocs`, `--gc-sections`, `--icf=all`.

A third generator wrote kernel-style scripts (`LOAD_OFFSET`, `AT(ADDR(x) -
LOAD_OFFSET)`, a `.data..percpu` section linked at a low VMA with its image
after `.init`, `__ex_table` PC-relative entries, `SORT(.initcall*.init)`,
`PT_NOTE`, `/DISCARD/` of `.exit.text`, `-z max-page-size`).

Volume: ≈6,400 firmware programs on 7 targets (≈5,500 compared, the rest
refused or crashed under LLD too), ≈1,550 kernel-style programs on 6
targets, ≈1,000 glibc C++ configurations on 3 targets.

| ID | Title | Cat | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-LLDSCRIPTRUN-01 | PHDRS: an empty aligned `.tdata` (only a symbol) before `.tbss`, both `:data :tls`, gives the RW PT_LOAD p_filesz 0x40 > p_memsz 0x8: Linux refuses the image (SIGSEGV before the first instruction); LLD sizes it to the last member (memsz 0x48). Same with no `.tdata` input at all when the `.tbss` is 64-byte aligned and last in the LOAD (LLD has the mirror-image problem when a `.bss` follows, which bald gets right) | A | `crates/bald-layout-script-phdr/src/lib.rs` LLD PT_LOAD extents (filesz to the last member's offset, memsz without `.tbss` / the empty `.tdata`) | `crates/bald/tests/audit34_lldscriptrun.rs::a34_lldscriptrun_01_phdrs_empty_aligned_tdata_before_tbss_keeps_memsz_over_filesz` | fixed ([verification](round14-2026-11-10/README.md)) |
| A34-LLDSCRIPTRUN-02 | an output section holding only an unused `PROVIDE` and an `ALIGN` (`.kset : ALIGN(8) { PROVIDE(__start_k = .); }`) between two read-only sections splits the R PT_LOAD; both halves map the same virtual page from different file pages, so the program reads the wrong `.rodata` bytes (a C++ library's exception `what()` came out empty); LLD drops the section and keeps one LOAD. Second manifestation: with `--no-rosegment` an empty GNU-style `.preinit_array : { PROVIDE_HIDDEN(__preinit_array_start = .); KEEP(*(.preinit_array)) PROVIDE_HIDDEN(...); }` after `. = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & ...)` stretches the R E LOAD of a C++ shared library over the next page, which the RW LOAD also maps: glibc refuses `dlopen`/`DT_NEEDED` ("ELF load command address/offset not page-aligned"; LLD's library loads) | A | `crates/bald-layout-script-segments/src/lld.rs` `header_loads_prepared`/`absent` and the LOAD split in `layout_retained` | `crates/bald/tests/audit34_lldscriptrun.rs::a34_lldscriptrun_02_provide_only_aligned_section_does_not_split_rodata_page` | fixed ([verification](round14-2026-11-10/README.md)) |
| A34-LLDSCRIPTRUN-03 | ARM: `.ARM.exidx : { *(.ARM.exidx*) }` then `/DISCARD/ : { *(.exit.text) }` is refused ("sh_link of section `.ARM.exidx` points to discarded section `.exit.text`", both personalities); LLD 23 and GNU ld 2.44/2.42 drop the unwind index with its code and the program exits 7 | D | `crates/bald-layout-input-placement/src/lib.rs` `place` (the `__patchable_function_entries` refusal rule applied to `SHT_ARM_EXIDX`) | `crates/bald/tests/audit34_lldscriptrun.rs::a34_lldscriptrun_03_arm_exidx_of_discarded_exit_text_is_dropped` | fixed ([verification](round14-2026-11-10/README.md)) |

## Not filed

- LLD 23's own programs that crash (bald's run): `. = addr` moving backwards
  after an `OVERLAY` or a RAM2 section (LLD wraps p_memsz); `OVERLAY` with
  `> region` (LLD refuses the syntax) or in PHDRS mode (LLD: overlapping
  file ranges); `-z separate-code` / `separate-loadable-segments` with a
  script placing writable `.init_array` on the page after `.rodata` (LLD's
  file pages disagree, both linkers' programs read zeros); a
  `.tdata` whose address is padded for alignment in `> RAM AT> ROM`
  followed by a section `> RAM2 AT> ROM` (LLD's `.tdata` and `.fast` LMAs
  overlap and its program reads a wrong TLS value; bald refuses the link
  with an LMA-overlap error, which is the safer outcome); static glibc
  programs whose script has `PROVIDE_HIDDEN(__rela_iplt_start = .)` in
  `.rela.dyn` (LLD's `__rela_iplt_*` bracket nothing, `__libc_setup_tls`
  jumps to 0; bald's program runs).
- LMA bookkeeping around a NOLOAD section between `AT> ROM` sections in a
  PHDRS LOAD: LLD 23 is itself inconsistent (it refuses some layouts with
  "load address range overlaps", links others whose physical images
  overlap); bald refuses some of the latter. Not filed: LLD's accepted
  outputs place two LMA images on the same ROM bytes.
- Kernel style with `-z max-page-size=0x200000 --no-rosegment` and a
  section linked below one page (`.data..percpu 0x100000`): bald refuses
  ("not enough room for program headers"); LLD 23 links a file that maps
  its headers at virtual address 0 with a 768 MiB first PT_LOAD, which a
  kernel with `vm.mmap_min_addr` > 0 will not load. Not filed.
- Kernel style otherwise clean (only `SIZEOF_HEADERS`-dependent `_text`).
- ppc64le far calls ROM→RAM: LLD uses a `.branch_lt` thunk, bald another
  form; `.tdata` moves by 8 bytes, run-time values identical.
- Layout-only differences: `SIZEOF_HEADERS` (LLD emits two PT_GNU_RELRO
  for the ROM/RAM split, bald one), `_etext`/LMAs moved by different code
  sizes (thunks, RISC-V relaxation).
