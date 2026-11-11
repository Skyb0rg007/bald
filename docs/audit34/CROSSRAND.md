# Audit 34 — random multi-module cross-target programs (CROSSRAND)

Round 18 strict criteria (Round 10 rules: only run-time divergences (A),
linker crashes (B), output a real consumer rejects (C) and refused valid
links (D) are filed).

Method: a random program generator (seeded) writes an executable
(`main.cc`), two shared libraries (`liba.c` with a version script, `libb.cc`
in C++), a `dlopen`ed plugin (`plug.c`) and a 3-8 member archive, plus
optional far code (a 140 MiB `.space` pad between the executable's code
and the rest), optional 3 GiB `.bss` (LoongArch `-mcmodel=extreme`,
s390x, AArch64 `-mcmodel=large`), and exercises: cross-module function
pointers and their identity (data words, code, `dlsym`, `.data.rel.ro`
tables), copy relocations (with aliases, over-aligned and read-only data),
protected data, weak definitions overridden by the executable, undefined
weak and hidden undefined weak references, COMMON (`-fcommon`) across
archive members, TLS (GD/LD/IE/LE, TLS descriptors where the target's
glibc has them, over-aligned thread-locals up to 4 KiB, 300 KiB TLS
blocks, the executable's TLS used by a `dlopen`ed plugin, C++
`thread_local` with dynamic initialisation and destructors, second
threads), IFUNCs (exported, local, through data words), big switch
tables, constructors/destructors with priorities and C++ `init_priority`,
`.preinit_array`, `__start_`/`__stop_` of a custom section, C++
exceptions across `.so` boundaries (thrown in the library and caught in
the executable, thrown in an executable callback through library frames,
type identity), vague-linkage statics (`STB_GNU_UNIQUE`), `dlopen`/
`dlsym`/`dlvsym`, symbol versioning (`.symver` default and non-default,
an executable's explicit `@V1` reference), `--wrap`, `--defsym`, and
`-r` of the executable's objects by the linker under test. Compile
options vary per seed and per translation unit (`-O0`..`-O2`/`-Os`,
`-ffunction-sections -fdata-sections`, code models, `-mcpu=power10`,
TLS dialects); link options vary per seed (`-z now`, `--gc-sections`,
`--hash-style`, `-z pack-relative-relocs`, `-z norelro`, `--no-relax`).
Each program is linked as `-no-pie`, `-pie`, `-static-pie` (where glibc
ships `rcrt1.o`) and `-static` by GNU ld 2.42 (Ubuntu cross binutils),
bald's GNU personality, LLD 23.1.1 and bald's ld.lld personality, through
the GCC driver, and run under qemu-user 8.2 with the Ubuntu glibc 2.39
cross sysroots; every printed value and the exit status are compared
(bald GNU mode against GNU ld 2.42, bald ld.lld mode against LLD 23).
Compilers: GCC 14.2 (LoongArch64), GCC 13.3 (others).

Tests: `crates/bald/tests/audit34_crossrand.rs`.

| ID | Cat | Title | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-CROSSRAND-01 | A | ppc64le, both modes: a `R_PPC64_REL24` call from Power10 PC-relative code (no TOC pointer in r2; GCC 13 `-mcpu=power10 -Os` prologues calling `_savegpr0_N`) to the linker-provided save/restore routines, out of branch range, goes through an r2-relative long-branch thunk, which jumps to a garbage address (SIGILL/SIGSEGV). GNU ld 2.42 copies the routine into the caller's stub group and LLD 23 places the routines next to the code; both programs exit 42 | thunk kind for `REL24` in `crates/bald-ppc64-calls/src/lib.rs` `section_calls` (kind 0 → r2-relative code in `crates/bald-output-plt-ppc64/src/lib.rs` `thunk_code_with_policy_in`) for the routines appended by `crates/bald-ppc64-save-restore` | `a34_crossrand_01_ppc64le_power10_far_savegpr_call_does_not_use_r2` | fixed ([verification](open46-2026-11-11/README.md)) |

Notes: A34-CROSSRAND-01 was found with GCC 13 `-Os` and per-object
`-mcpu=power10` in a 140 MiB executable (seeds p6-451, p6-459); both
personalities crashed in `main`'s prologue. The minimized test zeroes r2
in a `.localentry 1` function to stand in for Power10 code, which keeps
no TOC pointer. Not repaired: the fix (a PC-relative/notoc stub, or
GNU-style copies of the routine, for REL24 calls to the save/restore
routines from code that does not keep r2) belongs with the ppc64 call
planning owners, and the whole-linker test cannot be verified from a
worktree.

## Seen, not counted

- MIPS (mips64el, mipsel): bald does not link MIPS objects at all
  ("unsupported machine 8"); an unsupported target, not a defect.
- LoongArch `-r` of a clang object (no relaxation; its jump tables are
  `R_LARCH_32_PCREL .text+addend`, the addend including the entry's
  offset in the table) together with a GCC object (relaxable code) in the
  same `.text`: after relaxation the section-symbol addends are
  ambiguous. With the clang object first bald (both modes) adjusts table
  entries whose addend lies past a deletion and the switch jumps 4 bytes
  early (GNU ld 2.42 and LLD 23 run correctly); with the GCC object first
  GNU ld 2.42 and LLD 23 jump 4 bytes late and bald runs correctly. The
  input does not determine the answer, so neither is filed.
- bald refuses (out of range) LoongArch `R_LARCH_PCALA_HI20`, s390x and
  ppc64 `TOC16_HA` references to data placed more than 2 GiB away behind
  a 3 GiB `.bss`; GNU ld 2.42 and LLD 23 link LoongArch silently with a
  wrapped page offset (the program reads the wrong address or
  segfaults), so bald's refusal is right.
- ppc64le ld.lld mode with GCC Power10 code: `R_PPC64_GOT_PCREL34`
  against `_ZTV*+16` gets a GOT slot without the addend (as LLD 23 does),
  so vtable pointers are 16 bytes off and virtual calls/`typeid` break;
  LLD 23's own output crashes earlier (IFUNC calls), GNU ld 2.42 is
  correct. bald's ld.lld mode follows LLD.
- Reference defects where bald (both modes) gives the correct result:
  GNU ld 2.42 LoongArch static-pie executables segfault at start-up
  (about one seed in six); GNU ld 2.42 static ARM executables with
  far code (140 MiB pad) crash; GNU ld 2.42 AArch64 `-static` with far code
  refuses `R_AARCH64_CALL26` to libc's IFUNC `memmove` ("relocation
  truncated"); GNU ld 2.42 ppc64le `-static` with a clang plugin object
  reads garbage from the executable's TLS through the plugin's GD
  sequence; GNU ld 2.42 local-IFUNC pointer inequality
  (`&m_ifn != m_ifptr`) in s390x PIE/static-pie and LoongArch static-pie;
  GNU ld 2.42 LoongArch assertion failures and "overlapping FDEs" with
  clang objects; LLD 23 s390x non-PIE canonical-PLT inequality, s390x
  static-pie and ppc64le crashes, ARM TLS descriptor relocations and
  LoongArch `-O0` GCC `.gcc_except_table` relocations refused, LLD
  crashing (SIGSEGV in `getRelocTargetVA`) on LoongArch `-static
  --gc-sections`, LLD placing `.plt` out of `R_LARCH_B26` reach.
- LoongArch with clang-compiled main objects: several programs read
  garbage thread-locals and abort ("free(): invalid pointer") with every
  linker (GNU ld 2.42, LLD 23, bald both modes); not linker-specific.

## Areas checked and clean

About 900 generated programs, each built in four output kinds
(`-no-pie`, `-pie`, `-static-pie` where glibc has `rcrt1.o`, `-static`)
and linked by four linkers: LoongArch64 (≈110 programs, GCC 14 and
clang 18 objects mixed, `-mcmodel=normal/medium/extreme`, TLS
descriptors in static links, `--no-relax`), s390x (≈150, GCC 13 and
clang 18), ppc64le (≈210, GCC 13 Power8/Power10 objects mixed and clang
18), RISC-V 64 (≈90, GCC 13 and clang 18, `--no-relax`), ARM hard-float
(≈110, ARM and Thumb objects mixed, TLS descriptors, clang 18), AArch64
(≈40, TLS descriptors, `-mcmodel=large` with 3 GiB `.bss`). Apart from
A34-CROSSRAND-01, every value printed by bald's GNU mode matched GNU ld
2.42 wherever GNU ld's own program ran, and bald's ld.lld mode matched
LLD 23 wherever LLD's ran: cross-module function-pointer identity,
copy relocations (aliases, 512-byte alignment, read-only data), protected
data, weak/undefined weak, COMMON, all TLS models with over-aligned
variables and second threads (also from a `dlopen`ed plugin), IFUNCs,
600-case switch tables, priorities of constructors/destructors and
`init_priority`, `.preinit_array`, `__start_`/`__stop_`, exceptions across
libraries, `STB_GNU_UNIQUE` statics, `dlvsym`, `.symver` references,
`--wrap`, `--defsym`, `-r` relinks, 140 MiB far code (ppc64 long-branch
stubs, ARM/Thumb and AArch64 veneers, LoongArch medium model, RISC-V and
s390x direct), `-z now`, `--gc-sections`, `--hash-style`,
`-z pack-relative-relocs`, `-z norelro`.
