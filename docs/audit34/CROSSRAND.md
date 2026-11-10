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
| A34-CROSSRAND-01 | A | ppc64le, both modes: a `R_PPC64_REL24` call from Power10 PC-relative code (no TOC pointer in r2; GCC 13 `-mcpu=power10 -Os` prologues calling `_savegpr0_N`) to the linker-provided save/restore routines, out of branch range, goes through an r2-relative long-branch thunk, which jumps to a garbage address (SIGILL/SIGSEGV). GNU ld 2.42 copies the routine into the caller's stub group and LLD 23 places the routines next to the code; both programs exit 42 | thunk kind for `REL24` in `crates/bald-ppc64-calls/src/lib.rs` `section_calls` (kind 0 → r2-relative code in `crates/bald-output-plt-ppc64/src/lib.rs` `thunk_code_with_policy_in`) for the routines appended by `crates/bald-ppc64-save-restore` | `a34_crossrand_01_ppc64le_power10_far_savegpr_call_does_not_use_r2` | failing |
