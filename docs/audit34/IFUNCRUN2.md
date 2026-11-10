# Audit 34 — IFUNC run-time matrix, remaining targets (IFUNCRUN2)

Round 14 strict criteria (Round 10 rules): only run-time divergences (A),
linker crashes (B), output a real consumer rejects or misreads (C) and
refused valid links (D) are filed. Every observed value is checked
individually (one line per symbol: each module's call result, nine address
equalities, nine calls through the addresses, stored-pointer calls, `dlsym`).

Method: the IFUNCRUN generator and runner (three modules: executable,
`libB.so` needing `libA.so`; static, global, hidden, protected, weak, alias,
`--defsym`/script alias, interposed and version-script-local IFUNCs; code,
`.data` and `.data.rel.ro` addresses) run as the FULL matrix on the eight
targets round 13 covered only with a reduced option set: ARM, Thumb,
ppc64le, ppc64 ELFv1 (`-fPIC` executables), ppc32, s390x, LoongArch64 and
sparc64 — output non-PIE, PIE, static, static PIE (s390x, LoongArch64) ×
{plain, `-fno-plt`} × {base, executable IFUNCs used by libraries,
resolver reading relocated data, script alias, `-r` first} × 14 option sets
(round 13's 11 plus `--hash-style=sysv|gnu|both`, the last with
`-z pack-relative-relocs`), 3,516 configurations. New dimensions, on those
eight targets and on x86-64, AArch64 and RISC-V 64 (438 more):
`-r` crossed between linkers (bald `-r` of each personality, then the final
link by GNU ld 2.44 / LLD 23, and GNU/LLD `-r` then bald's final link),
`--wrap=a_g --wrap=ex_g` (library and executable IFUNCs wrapped,
`__real_` calls and addresses), executable `--defsym e_ds=a_g` (an IFUNC
defined in `libA.so`) and `--defsym e_dsx=ex_g` (an executable IFUNC).
Each bald personality is compared with its reference (GNU ld 2.44 Ubuntu
cross builds; LLD 23.1.1, or GNU ld 2.44 where LLD lacks the target), glibc
2.39 under qemu-user. m68k and sh4 are not covered: GNU ld 2.44 has no IFUNC
support there (assertion failure and SIGSEGV linking a minimal IFUNC), and
bald refuses the input with a diagnostic.

Tests: `crates/bald/tests/audit34_ifuncrun2.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-IFUNCRUN2-01 | GNU mode, ppc32 and sparc64 `-shared -Bsymbolic` / `-Bsymbolic-functions`: a protected IFUNC's GOT slots and data words get `R_*_RELATIVE` to the library's `.iplt` stub while `g` stays exported as `IFUNC` at the resolver, so the executable's `&g` (resolver result) differs from the library's (`0 0` vs GNU ld 2.44's `1 1`) | A | wrong-output (run time: two addresses for one function) | crates/bald-output-dyn-symbols/src/lib.rs (`pic_ifunc`: GNU-mode protected IFUNC exported at its resolver) vs crates/bald-layout-dyn-common/src/binding.rs `preemptible_export_general` (protected IFUNC bound locally under `-Bsymbolic`) | `a34_ifuncrun2_01_bsymbolic_protected_ifunc_library_address_matches_its_export` | fixed ([verification](round14-2026-11-10/README.md)) |

Verification: the test fails on `02a73ac90b` main
(`/home/user/bald`'s `cargo test -p bald --test audit34_ifuncrun2`) with
`lib_word gets R_PPC_RELATIVE 230` against `g` exported `IFUNC` at
`0x1b0`; its check accepts GNU ld 2.44's output for the same objects
(`R_PPC_IRELATIVE 190` with `g` at `0x190`; `R_SPARC_64 g`). Run time (qemu,
glibc 2.39, PIE comparing `&g` with the library's word and GOT load):
GNU ld 2.44 `1 1`, bald GNU mode `0 0`, bald ld.lld mode `1 1`; without
`-Bsymbolic`, or with default visibility, bald prints `1 1`. Not repaired:
the likely repair (export the stub as `FUNC`, as for a default-visibility
IFUNC, or route the library's references through `IRELATIVE` like GNU)
needs a whole-linker rebuild to verify.

## Seen, not counted

- Further instances of filed roots:
  - A34-IFUNCRUN-03 (ld.lld mode, lone `--defsym` alias of an IFUNC gets a
    different address on s390x/LoongArch64): also ppc32 static, s390x and
    LoongArch64 `-shared -Bsymbolic` (`&a_ds != &a_g` inside `libA`, LLD 23
    equal), and an executable `--defsym e_dsx=ex_g` of a canonical
    executable IFUNC in s390x/LoongArch64 non-PIE executables (`e_dsx`
    stays `IFUNC`, `ex_g` is the `.iplt` stub).
  - A34-SYMRUN2-01 (GNU mode, a script alias of an IFUNC takes its own
    `.iplt` stub as value): in ARM/Thumb/ppc64 `-shared` with
    `-Bsymbolic(-functions)` / `--dynamic-list(-data)` and `a_ds = a_g;`,
    `a_ds` is exported as `FUNC` at a stub, so `dlsym("a_ds")` differs from
    the library's `&a_ds`.
  - The ld.lld-mode script alias not recorded (A34-SYMRUN2-03 root) and the
    ld.lld ppc64 ELFv1 static alias rule, as round 13 noted.
- Unsupported resolver-order dependencies: ld.lld mode on ppc64 ELFv1 and
  sparc64 crashes in ld.so while relocating `libA.so` when a resolver
  dereferences a pointer that itself needs a symbolic dynamic relocation
  (`R_PPC64_ADDR64` / `R_SPARC_GLOB_DAT chain_cfgp_a`): the records are in
  dynamic-symbol order and the IFUNC's record precedes the pointer's. GNU ld
  happens to order the other way; glibc does not support resolvers that read
  data needing relocation.
- Reference defects: LLD 23's own final link of LLD `-r` objects crashes on
  ppc64le (bald's `-r` objects of either personality crash there too and
  are correct under GNU ld 2.44, and LLD's `-r` objects are correct under
  bald); GNU ld
  2.44 ARM SIGILL, s390x/sparc64/LoongArch link failures and assertions,
  ppc32/s390x/ARM static alias inequality, sparc64 null `&ex_g` in a
  library and inconsistent sparc64 `-Bsymbolic-functions` code/data
  addresses, glibc's fatal "IFUNC symbol referenced in a library is defined
  in the executable" for GNU-style PIEs (bald's GNU mode matches GNU).
- Semantics, not bugs: `--dynamic-list` binding of an unlisted IFUNC in
  ld.lld mode follows LLD 23 (local), which differs from GNU ld on ppc64/
  sparc64 where ld.lld mode is compared with GNU ld; ld.lld mode refuses
  `--dynamic-list-data` (no LLD option); LLD/bald refuse an executable PIE
  `--defsym` naming a symbol defined only in a library (GNU accepts it).
- Clean: every `--wrap`, `--hash-style` and `-z pack-relative-relocs`
  configuration on all eleven targets; bald `-r` output linked by GNU ld 2.44
  (both personalities) and by LLD 23 (except LLD's ppc64le defect), and
  GNU/LLD `-r` output linked by bald; IFUNCs in a library named by an
  executable `--defsym` (non-PIE and static).
