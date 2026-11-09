# Audit 34 — 32-bit ARM ELF (ARM32)

Round 8. Deep dive on 32-bit ARM (ARM and Thumb) core ELF linking in both
personalities against GNU ld 2.44 (`arm-linux-gnueabihf-ld`, Ubuntu 2.44
cross; 2.42 where noted) and LLD 23, with programs run under
`qemu-arm-static` against Ubuntu's armhf glibc 2.39 and gcc 13 runtime
(`libc6-armhf-cross`, `libc6-dev-armhf-cross`, `libgcc-13-dev-armhf-cross`).
ARMFEAT (exidx, CMSE, BE8, errata, TARGET1/2), ATTRS (attributes, e_flags)
and XARCH/RELOC (interworking veneers, ranges) were not refiled.

Tests: `crates/bald/tests/audit34_arm32.rs` (whole-linker) and
`crates/bald-output-apply-arm/tests/v4bx.rs`.

| ID | Title | Severity | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-ARM32-01 | `--fix-v4bx-interworking` keeps a marked `bx pc` (undefined on ARMv4); GNU ld 2.44 rewrites it to `mov pc, pc` as under `--fix-v4bx` (only other registers get `__bx_rN` glue) | wrong-output (runtime crash on ARMv4) | crates/bald-output-apply-arm/src/lib.rs `apply` (`R_ARM_V4BX` gated on `fix_v4bx` alone; bald-arm-a8 `is_v4bx_site` skips `pc`) | `crates/bald-output-apply-arm/tests/v4bx.rs::interworking_rewrites_bx_pc_as_mov_pc_pc`, `audit34_arm32.rs::a34_arm32_01_fix_v4bx_interworking_rewrites_bx_pc` | fixed (the e2e test passes once the shared binary is rebuilt) |
| A34-ARM32-02 | Static executable (both personalities; AArch64 too): `.got` is `SHF_ALLOC` only and sits in the `R E` text segment; GNU ld 2.44 and LLD 23 make it `WA` data | wrong-output (low, section/segment flags) | crates/bald-layout-dyn-got/src/lib.rs `configure_got_section` | `audit34_arm32.rs::a34_arm32_02_static_executable_got_is_writable` | failing |
| A34-ARM32-03 | GNU mode `-pie`/`-shared`: a data word naming a local IFUNC also gets an unused `.iplt` entry and a second `R_ARM_IRELATIVE` (resolver runs twice); GNU ld 2.44 writes one IRELATIVE on the word (x86-64, i386, RISC-V likewise) | wrong-output (low) | GNU-mode IPLT demand for a PIC absolute word (bald-reloc-scan-loop `absolute_word`); crates/bald-output-apply/src/arch.rs finds the resolver through `layout.iplt.slots` | `audit34_arm32.rs::a34_arm32_03_pic_data_word_to_local_ifunc_has_one_irelative` | failing |
| A34-ARM32-04 | GNU mode: linker-defined `__exidx_start`/`__exidx_end` are `GLOBAL DEFAULT` and `__rel_iplt_start`/`_end` (`__rela_iplt_*` on x86-64) `GLOBAL HIDDEN` in `.symtab`; GNU ld 2.44's `PROVIDE_HIDDEN` makes them `LOCAL DEFAULT`, as bald already does `__init_array_start` | wrong-output (low, metadata) | crates/bald-layout-assign-values/src/lib.rs (GNU-mode local list), crates/bald-elf-reserved-symbols/src/lib.rs `local_symbol` | `crates/bald-elf-reserved-symbols/tests/gnu_local_bounds.rs::gnu_provide_hidden_bounds_are_local`, `audit34_arm32.rs::a34_arm32_04_gnu_provide_hidden_bounds_are_local` | fixed (the e2e test passes once the shared binary is rebuilt) |
| A34-ARM32-05 | GNU mode `--emit-relocs` with `--warn-unresolved-symbols`/`--unresolved-symbols=ignore-*`/`--noinhibit-exec`: emitted relocations against a let-through strong undefined symbol name symbol 0 and the name is left out of `.symtab`; GNU ld 2.44 and LLD 23 keep it `GLOBAL UND` and name it (x86-64 likewise) | wrong-output (low, metadata) | crates/bald-layout-assign-values/src/lib.rs `resolve_general` (`Definition::WeakUndef` drop rule ignores emitted relocations) | `audit34_arm32.rs::a34_arm32_05_emit_relocs_keep_allowed_undefined_symbols` | failing |

Verification: every test fails on `ec1127652e`-era main's shared binary for
the stated reason (`cargo test -p bald --test audit34_arm32` run in
`/home/user/bald`); expected outputs were checked against GNU ld 2.44 and
LLD 23.1.1 with the same inputs. -01 and -04 are repaired in this tree
(unit tests pass); their whole-linker tests pass once the binary is rebuilt.

Clean (no divergence found): ARM/Thumb C and C++ programs (exceptions,
`std::thread`, `thread_local`, regex/iostream, `std::async`) linked
`-no-pie`, `-pie`, `-static`, `-shared` (+ `-z now`, `--long-plt`,
`--gc-sections`, `--icf=all`, `--pic-veneer`, `-z max-page-size=4096`) and
run under qemu; PLT0/PLT/long-PLT bytes, lazy `.got.plt` slots,
`DT_PLTGOT`; `GOT_BREL`/`GOT_PREL`/`GOTOFF32`/`BASE_PREL` with
`_GLOBAL_OFFSET_TABLE_` in exe/PIE/DSO/static; canonical PLT entries and
pointer equality for ARM and Thumb DSO functions; copy relocations; IFUNC
(static `.iplt`, IRELATIVE, Thumb resolvers); TLS GD/LD/IE/LE in every
output kind and hand-written TLSDESC (ARM and Thumb, kept, IE- and
LE-relaxed) run under qemu; sweeps of `ALU_PC_G0..G2`, `LDR_PC_G0..G2`,
`LDRS_PC_G0..G2` (encodings, sign, residual overflow), `ALU_SB`/`LDR_SB`/
`LDC_SB` groups (GNU mode = GNU 2.44), Thumb `PC8`/`PC12`/`ALU_PREL_11_0`,
`JUMP8/11/19/24`, `CALL`/`JUMP24`/BLX (odd/even halfword), MOVW/MOVT ABS and
PREL at range boundaries against ARM, Thumb, data and odd-address targets;
`PREL31` limits; `--fix-v4bx`; ARMv4T/v5TE interworking veneers run on
`ti925t`/`arm926`; Cortex-M3/M4 Thumb-only thunks (ABS and `--pic-veneer`);
BE8 PLT/GOT bytes; `-r` round trips (bald→GNU and GNU→bald); relocation fuzz
(400 seeds × 8 modes, no panics; 300-seed differential against GNU).

Seen, not counted:
- GNU mode gives every PLT entry a Thumb `bx pc` stub (16-byte entries,
  canonical address at +4) where GNU ld 2.44 adds one only for Thumb
  B/B.W callers (documented design); ld.lld mode uses the GNU PLT shape,
  not LLD's (layout only).
- GNU mode relaxes a TLS descriptor against a global defined in the
  executable to local-exec; GNU ld 2.44 stops at initial-exec (it relaxes
  to LE only for local symbols). Same results, fewer GOT slots.
- Relaxed ARM-state `TLS_CALL` and weak ARM calls become `nop`
  (`e320f000`) on pre-v6K cores where GNU writes `mov r0, r0`; qemu
  arm926 runs it.
- Thumb-only (M-profile) PLT: bald publishes the canonical address with the
  Thumb bit set; GNU ld 2.44 and LLD 23 publish it even (bald's is the one a
  `blx` can use).
- Thumb `b.n`/`beq.n` (`JUMP11`/`JUMP8`) to a DSO function or ARM code are
  refused; GNU ld and LLD branch into ARM code (broken output either way).
- GNU-mode thunks near the ±32 MiB BLX limit where GNU/LLD reach directly
  (planner margin; correct code). `JUMP19` beyond ±1 MiB gets a thunk where
  GNU ld errors.
- `R_ARM_ABS32` against a TLS symbol: GNU ld warns, bald is silent.
- GNU ld 2.44 (Ubuntu build) writes `GNU_STACK RW` for objects without
  `.note.GNU-stack` and only `.gnu.hash`; bald follows 2.42 (`RWE` with the
  warning; both hash tables) — distribution configuration, not ARM.
- LLD 23 itself loops (ARMv4T B to a far local label) and has no
  `LDC_PC_G*`/SB-group support; bald refuses `LDC_PC_G*` (documented).
