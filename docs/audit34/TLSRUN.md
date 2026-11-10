# Audit 34 — thread-local storage run-time matrix (TLSRUN)

Round 11 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: one C program (`refs.c` compiled as several translation units, one
per access model: the output kind's own code model, `-fPIC` GD, `-fPIC` LD,
IE, LE, and TLS descriptors GD/LD/IE where the compiler has them —
`-mtls-dialect=gnu2` on x86-64/i386/ARM (gcc), `trad` on AArch64 (gcc),
`desc` on RISC-V (clang)), plus extra units for `-mcmodel=large/medium`
(x86-64), `tiny`/`large` and `-mtls-size=12/32/48` (AArch64), `medany`
(RISC-V), `medium`/`extreme` (LoongArch), `small`/`large` and power10
PC-relative TLS (ppc64le), Thumb and `-mlong-calls` (ARM), `-march=z10/z14`
(s390x) and `-fno-plt` (x86-64, i386). Variables: initialised `.tdata`,
`.tbss`, 64- and 4096-byte aligned, 8 KiB arrays in `.tdata` and `.tbss`,
static locals (LD), a static-archive member's variable, a shared library's
variables read through GD and IE, an executable's variable read by the
library through IE, a dlopened library's variables (GD and static-TLS IE)
that also read the executable's variable. Four threads write and read every
variable through every unit and check values, alignment, cross-unit and
cross-module `&x` equality and per-thread layout. Output kinds: non-PIE,
PIE, static, static PIE, shared library (linked and dlopened). Extra
dimensions: `-O0`/`-O2`, gcc and clang, `--no-relax`, `--gc-sections`,
`-z now`, `-z lazy`, `-z norelro`, `-z noseparate-code`,
`-z separate-loadable-segments`, `-z max-page-size`/`common-page-size=65536`,
`--sort-section=alignment|name`, `--hash-style=sysv`, `--no-rosegment`
(ld.lld), `-z pack-relative-relocs` (PIE, static PIE, shared),
`--icf=all --gc-sections` (ld.lld), clang `-flto` (LLVMgold for GNU ld),
TLS alignment 16 KiB and 64 KiB, `-N`/`-n`, `--no-tls-optimize` and
`--no-tls-get-addr-optimize` (ppc64), `-r` of every unit by bald (both
modes) then the final link by every linker; TP/DTP offsets as `.data` words
(`@tpoff`/`@dtpoff`, `@ntpoff`, `(tpoff)`/`(tlsldo)`, `@tprel`/`@dtprel`,
`.dtpreldword`, `%r_tls_dtpoff64`); interposition of a library's
thread-locals by the executable under plain, `-Bsymbolic`,
`-Bsymbolic-functions` and version-script exports; C++ `thread_local`
(dynamic initialisation, `_ZTW`/`_ZTH`, destructors) on x86-64, AArch64 and
RISC-V; and a random layout fuzzer (1–12 variables of random size and
alignment up to 4096, random models per unit, 1–4 units; about 840
programs, clang and gcc). Compilers: clang 18 for every target, gcc 13 for
x86-64, i386, AArch64, RISC-V, ARM, ppc64le, ppc64, s390x, sparc64 and gcc
14 for LoongArch (TLS descriptors with linker relaxation). Targets: x86-64
(native), i386, AArch64, ARM hard-float, RISC-V 64, ppc64le, ppc64 ELFv1,
s390x, LoongArch64 and sparc64 under qemu-user with Ubuntu glibc 2.39 cross
sysroots. References: GNU ld 2.44 (Ubuntu cross builds; 2.42 where noted)
and LLD 23.1.1 (not for ppc64 ELFv1 and sparc64), bald as `ld` and
`ld.lld`.

Tests: `crates/bald/tests/audit34_tlsrun.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-TLSRUN-01 | GNU mode LoongArch64 `-shared -Bsymbolic-functions` binds exported thread-locals locally (symbol-less `TLS_DTPMOD64`/`TPREL64`): an executable's interposing definition is ignored by the library (`lt=6/100/100` instead of `6/6/6`). GNU ld 2.44 and LLD 23 keep them symbolic; only GNU ld 2.42 bound them locally | A (wrong thread-local bound) | `crates/bald-layout-dyn-common/src/binding.rs` `preemptible_export_general` (`local_tls` includes `EM_LOONGARCH`) | `a34_tlsrun_01_loongarch_gnu_bsymbolic_functions_keeps_exported_tls_preemptible` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Notes on A34-TLSRUN-01: `crates/bald/tests/elf_dynamic_round2.rs`
`gnu_symbolic_tls_binding_follows_backend` asserts the GNU ld 2.42
behaviour for `loongarch64-linux-gnu` (`local = true` for all three flags);
it must flip with the fix (GNU ld 2.44 also keeps LoongArch thread-locals
symbolic under `--dynamic-list-data` and an explicit `--dynamic-list` that
omits them; bald documents binding unlisted thread-locals locally for the
latter, so only `-Bsymbolic-functions` is counted). ppc32/ppc64 and m68k
still bind locally in GNU ld 2.44, so only the LoongArch entry is stale.

## Not filed

- Known: A34-SYMRUN-04 (x86-64 GNU-mode gnu2 local-dynamic,
  `_TLS_MODULE_BASE_@tlsdesc` + `x@dtpoff`) reproduces in every
  executable kind whenever gcc emits a descriptor LD sequence, including
  `-mcmodel=large -mtls-dialect=gnu2` and `-fno-plt -mtls-dialect=gnu2`
  for static locals; not refiled.
- Documented divergences: i386 `R_386_TLS_LE`/`LE_32` and s390x
  `R_390_TLS_LE32/64` (non-PIC local-exec code) in `-shared` are refused in
  GNU mode (GNU ld 2.44 emits `TLS_TPOFF` text relocations and the program
  runs); `docs/compatibility.md` states both.
- Reference-only failures where bald is right: GNU ld 2.44 ppc64le/ppc64
  `R_PPC64_TPREL64` data words are off by 0x7000 in executables; GNU ld
  2.44 ppc64le IE→LE relaxation of clang `-O2` code reads 32-bit
  thread-locals as 64-bit; GNU ld 2.44 ARM with gcc `-mtls-dialect=gnu2`
  units mixed with GD/LD units segfaults, its lazy TLS descriptors on
  i386 and ARM segfault under qemu, and its ARM `-z now` library reads a
  protected thread-local's neighbour; GNU ld 2.44 x86-64 executables with
  a 64 KiB-aligned thread-local fail to load; GNU ld 2.44 keeps
  LoongArch `-mcmodel=extreme` TLS descriptors dynamic in executables
  (glibc 2.39 cannot load them; bald relaxes them); LLD 23 static-PIE s390x
  segfaults; LLD 23 refuses AArch64 trad LD, x86-64 gcc large-model LD,
  LoongArch `extreme` IE (and crashes).
- ARM `-Bsymbolic-functions`: GNU ld 2.44 binds exported thread-locals
  locally; bald keeps them preemptible like LLD 23 and as the option is
  specified (functions only).
- `-n` static executables segfault with LLD 23 and with bald's ld.lld mode
  alike (overlapping pages of differently-protected LOAD segments); a
  4096-aligned TLS block happens to hide it for LLD.
- Equal to the references everywhere else in the matrix described above,
  including every `-r` round trip, all TP/DTP data words that both a
  reference and bald accept, interposition under every export mode on all
  eight dynamic targets, C++ `thread_local`, and the layout fuzzer.
