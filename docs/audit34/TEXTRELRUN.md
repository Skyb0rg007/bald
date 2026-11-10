# Audit 34 — TEXTRELRUN (round 17 strict criteria)

Current repair status (2026-11-10): both selected findings are fixed in `cbddef8161ed09687366cd9481ec0475ad531bf4`, including the concurrently merged upstream named load-bias anchor and i386 TLS fix; see the [repair and verification report](open18-2026-11-10/README.md). The original audit observations and counts below remain historical.

Round 17 strict criteria (same as round 10): only (A) wrong run-time
behaviour, (B) linker crash, (C) output a real consumer rejects, (D) valid
link refused.

Method: a generator of non-PIC getter functions, each returning one
absolute reference built by the target's own absolute instruction forms,
linked `-shared -z notext` (the program linked by GNU ld 2.44 against the
library) and `-pie -z notext` (everything linked by the linker under test)
and run under qemu-user (native for x86-64 and i386) with glibc 2.39
sysroots. Every returned value is compared individually with the same
expression stored in a writable `.data` word (an ordinary dynamic
relocation) and, for imports, with the defining library's own view of the
address; call forms compare each callee's return value; TLS forms
(`tp + offset`) are compared with the C program's `&var` and with each
variable's initial value. Linkers: bald as `ld` and as `ld.lld`, GNU ld
2.44 (Ubuntu 25.04 cross builds), LLD 23.1.1; acceptance probed per form and
per target so that one refusal does not hide the other sites.

Forms: x86-64 `movabs $sym` and `.quad` in `.text`, `call`/`jmp`; i386
`movl $sym`, `pushl $sym`, `movl lit` (absolute loads of `.text` words),
`call`/`jmp` (`R_386_PC32`), `@ntpoff`/`@tpoff`/`@indntpoff`; AArch64
`movz/movk` `MOVW_UABS_G0..G3`, `ldr` literal of `.xword`, `bl`/`b`, TLS LE;
ARM and Thumb `movw/movt`, literal-pool `.word` (also `(tpoff)`), `bl`/`b`;
RISC-V `lui/addi` `HI20/LO12` (norelax), `auipc/ld` of `.dword`, `call`/`tail`,
TLS LE; ppc64le `@highest/@higher/@high/@l` (and `@h`), `bcl` literal
`.quad`, TLS `@tprel@ha/@l` and `.quad @tprel`; ppc32 `@ha/@l`, `@h/@l`,
literal `.long`, `bl`/`b`, TLS LE; s390x `larl/lg` literal `.quad` (also
`@ntpoff`), `brasl`/`jg`; SPARC64 `%hh/%hm/%hi/%lo`, `%h44/%m44/%l44`,
`rd %pc` literal `.xword`, `call`, `%tle_hix22/%tle_lox10`; LoongArch64
`%abs_hi20/%abs_lo12/%abs64_lo20/%abs64_hi12`, `pcalau12i/ld.d` literal,
`bl`/`b`, TLS LE. Targets: section symbols with addends (data, text,
rodata, bss), named locals, global default/protected/hidden objects and
functions, weak definitions, COMMON, a function in another section, a
library's objects and functions (copy relocations and canonical PLT
entries in PIEs, forced by `-fdirect-access-external-data` code), weak
undefined (+addend), global and local IFUNCs, merged-string pieces through
section and global symbols, global and local absolute symbols, `gdef+0x12345`,
`gdef-4`, global/protected/hidden/local thread-locals. Variants: base,
`-z separate-code`, `-z noseparate-code`, `-z relro -z now`, `-z norelro`,
`-z pack-relative-relocs` (also with `-z now -z separate-code`),
`--apply-dynamic-relocs`, `-z lazy`, `-Bsymbolic`, `--gc-sections`,
`-z max-page-size=65536`, `--no-rosegment`, `-r` then final link (same
linker), and in ld.lld mode `-z rel`/`-z rela`/`--pack-dyn-relocs=relr`.
Also: x86-64 `gcc -mcmodel=large` libraries, PIC and `-fno-pic` under
`-z notext`, in both personalities against GNU ld 2.44.

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-TEXTRELRUN-01 | A | ld.lld-mode i386 `-shared -z notext`: non-PIC `movl x@indntpoff, %eax` (`R_386_TLS_IE`, the GOT slot's absolute address) naming the library's own hidden/protected/local thread-local gets no `R_386_RELATIVE` text relocation; the code loads the slot's link-time address and the library segfaults. LLD 23, GNU ld 2.44 and bald's GNU mode write the RELATIVE record and run | wrong-output (run time) | `crates/bald-reloc-recovery/src/tls.rs::retain` (called from `bald-layout-dyn-inputs/src/inputs.rs` in ld.lld mode with TLS output) drops every absolute site naming a non-interposable TLS symbol, including `R_386_TLS_IE` slot-address sites | `crates/bald/tests/audit34_textrelrun.rs::lld_i386_shared_notext_indntpoff_of_own_thread_local_gets_relative_text_relocation` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-TEXTRELRUN-02 | C | GNU-mode ppc64/ppc32/sparc64 shared library needing a non-RELATIVE record for one of its own symbols (ppc64 absolute `@highest/@higher/@high/@l` or `@ha/@l` halves under `-z notext`; a misaligned pointer word: `R_PPC64_UADDR64`, `R_PPC_UADDR32`, `R_SPARC_UA64`) names a nameless `STB_GLOBAL` `STV_HIDDEN` load-bias dynamic symbol; GNU ld 2.44 cannot link anything against the library ("corrupt symbol table"). GNU ld uses `STB_LOCAL` section symbols | broken output (GNU ld consumer) | `crates/bald-output-dyn-symbols/src/lib.rs` (`dynamic.unaligned_base`: `st_name: 0`, `STB_GLOBAL`), allocated by `crates/bald-layout-dyn/src/sections.rs::configure_dynamic_sections` | `crates/bald/tests/audit34_textrelrun.rs::gnu_mode_shared_library_has_no_nameless_global_dynamic_symbol` | fixed ([verification](open18-2026-11-10/README.md)) |

Category summary: 1 A, 1 C (both failing). No B or D bug was found.

Verification (both on `bb60f0066a` main, `cargo test -p bald --test
audit34_textrelrun` in `/home/user/bald`): -01 runs natively — the program
exits 0 with the library linked by bald as `ld`, by LLD 23.1.1 and by GNU ld
2.44, and dies with SIGSEGV with bald as `ld.lld` (the library's `.rel.dyn`
holds only the two symbol-less `R_386_TLS_TPOFF` slot records; LLD 23 adds
one `R_386_RELATIVE` per `movl`). -02: the test checks `.dynsym` for global
symbols without names and, when the GNU 2.44 cross linkers are on `PATH`,
links a library against each output: `powerpc64le-linux-gnu-ld`,
`sparc64-linux-gnu-ld` and `powerpc-linux-gnu-ld` all fail with
"corrupt symbol table"; renaming the anchor (any name) makes the same link
succeed, and GNU ld 2.44's own libraries of the same shape link. The bald
libraries themselves load and run correctly under qemu.

Suggested repair for -01 (not applied: it needs a `bald` rebuild to verify):
in `bald_reloc_recovery::tls::retain`, keep a site when
`object.e_machine == EM_386 && rela.rtype() == R_386_TLS_IE`.

## Coverage that came back clean

About 150 absolute references per program on 10 targets × 2 output kinds ×
≈17 variants, each checked individually, in both personalities:

- every accepted instruction form and literal-pool word above against every
  target kind, including IFUNCs (local and global) referenced from text,
  merged-string pieces, section symbols with addends, absolute symbols,
  weak undefined symbols (+addend), COMMON, a library's data and functions
  through copy relocations and canonical PLT entries in PIEs;
- `DT_TEXTREL`/`DF_TEXTREL` present whenever the loader had to write text
  (every run would fault otherwise), relocation sites inside `PT_LOAD`s with `-z separate-code`, `-z max-page-size=65536`, RELRO and
  `-z now`; RELR (`-z pack-relative-relocs`) leaves text words in RELA where
  needed; `--apply-dynamic-relocs`; `-r` round trips;
- TLS: i386 `@indntpoff` in GNU mode (shared and PIE), x86-64/i386 local
  exec in PIEs, AArch64 local exec in GNU-mode shared libraries (GNU ld
  2.44 accepts; bald GNU mode matches and runs), all LE forms in PIEs;
- non-PIC calls/jumps (`R_386_PC32`, `R_PPC_REL24`, `WDISP30`, AArch64/ARM/
  Thumb branches, LoongArch `B26`, s390x in PIEs) to local, global,
  protected, hidden, IFUNC and imported functions;
- x86-64 large-code-model libraries (PIC: `GOTOFF64`/`GOT64`/`PLTOFF64`; and
  `-fno-pic` with `-z notext`).

## Not counted

- Documented refusals where GNU ld 2.44 accepts: narrow absolute fields
  against movable targets in PIC output on ppc32 (`@ha/@l`, `@h/@l`) and
  sparc64 (`%h44`, `%hh/%hm` for locals); LE TLS in shared libraries on
  i386 (`R_386_TLS_LE`/`LE_32`), ppc32/ppc64 (`TPREL16*`), s390x
  (`TLS_LE64`) and sparc64 (A34-S390SPARC-03); PC-relative branches to
  preemptible functions from s390x shared libraries (`brasl`/`jg`
  `PC32DBL`). GNU's own s390x `TLS_LE64` library gets the `+4` addend wrong
  even with `-z now`.
- GNU-mode ppc64 `-shared -z notext`: absolute halves naming an exported
  IFUNC are refused; GNU ld 2.44 links them but warns
  "R_PPC64_ADDR16_HIGHEST for indirect function `ifn' unsupported", so not a
  valid link by the reference's own account.
- Reference defects where bald is right: LLD 23 writes link-time values for
  AArch64 `MOVW_UABS`, ppc64 `@highest...` halves naming copied/canonical-PLT
  imports in PIEs (bald refuses in both modes, as GNU ld does); LLD 23 i386
  PIEs carry dynamic `R_386_GOTOFF` records glibc rejects; LLD 23 RISC-V,
  LoongArch and ppc32 outputs (and its i386 library once protected/hidden
  call targets are added; not analysed) crash;
  GNU ld 2.44's s390x libraries with `@ntpoff` text words segfault under
  lazy binding, crashes
  ppc64le PIEs with copied imports (wrong copy address), asserts on
  x86-64/LoongArch text relocations against IFUNCs, refuses protected
  symbols in AArch64/x86-64 text ("copy relocation against non-copyable
  protected symbol"), and relocates absolute symbols in s390x PIEs (known,
  SYMRUN).
- Addend-on-`@tpoff`/`@indntpoff` forms (`movl %gs:0; subl $tv+4@tpoff`)
  give `tv-4` in GNU ld 2.44 and bald alike; undefined by the ABI.
- ld.lld mode refuses `-z rel` on RELA targets (LLD 23's output of those is
  rejected by glibc), and `--pack-dyn-relocs=relr` without
  `GLIBC_ABI_DT_RELR` is rejected by glibc for LLD 23 as for bald.
