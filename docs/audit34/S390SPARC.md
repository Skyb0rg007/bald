# Audit 34 — s390x and SPARC V9 ELF (S390SPARC)

Round 8. Deep dive on the two big-endian 64-bit ELF targets in both
personalities against GNU ld 2.44 (`s390x-linux-gnu-ld`,
`sparc64-linux-gnu-ld`, Ubuntu 2.44 cross) and LLD 23.1.1 (s390x; LLD's
sparcv9 port lacks most of the relocations glibc's `crti.o` uses, so SPARC
was compared with GNU ld only). Programs were run under `qemu-s390x` and
`qemu-sparc64` against the Ubuntu glibc 2.39 cross sysroots
(`libc6-*-cross`, `libgcc-13-dev-*-cross`). Reference sources read:
binutils 2.44 `bfd/elf64-s390.c`, `bfd/elfxx-sparc.c`, LLD 23
`ELF/Arch/SystemZ.cpp`, `ELF/Arch/SPARCV9.cpp`.

Tests: `crates/bald/tests/audit34_s390sparc.rs` (clang's SPARC assembler;
types it cannot spell are written with a placeholder and retyped in the
object).

| ID | Title | Severity | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-S390SPARC-01 | GNU mode sparc64 `-shared`: an `R_SPARC_8`/`R_SPARC_16` data field (also `R_SPARC_32`/`%hi` above 4 GiB) naming a preemptible definition gets a symbolic dynamic relocation, but bald first range-checks the link-time address and refuses ("is out of range"); GNU ld 2.44 emits `R_SPARC_8`/`R_SPARC_16` and links | rejection | crates/bald-output-apply-sparc64/src/lib.rs `apply_section` (`absolute_field`/`check` on a loader-bound field) | `a34_s390sparc_01_gnu_shared_narrow_words_naming_preemptible_definitions_link` | failing |
| A34-S390SPARC-02 | sparc64 `R_SPARC_H34` (`sethi %h34`) and `R_SPARC_WDISP10` (`cwbe`/`cxb*` compare-and-branch) are refused as unsupported; GNU ld 2.44 applies both (LLD 23 has neither) | rejection | crates/bald-reloc-scan-sparc64/src/lib.rs `scan` (default arm), crates/bald-output-apply-sparc64/src/lib.rs | `a34_s390sparc_02_h34_and_wdisp10_are_applied` | failing |
| A34-S390SPARC-03 | GNU mode sparc64 `-shared`: local-exec TLS (`%tle_hix22`/`%tle_lox10`) is refused; GNU ld 2.44 emits symbol-less `R_SPARC_TLS_LE_HIX22`/`LOX10` dynamic relocations (`DT_TEXTREL`), which glibc's loader applies | rejection | crates/bald-reloc-scan-sparc64/src/lib.rs `scan` (`R_SPARC_TLS_LE_* if shared`) | `a34_s390sparc_03_gnu_shared_local_exec_keeps_dynamic_tls_le_relocations` | failing |
| A34-S390SPARC-04 | GNU mode sparc64 executable: initial-exec TLS of the executable's own thread-local keeps its TP-offset GOT load; GNU ld 2.44 relaxes it to local-exec (`sethi %hix`, `add`→`xor %lox`, `ldx`→`nop`/`mov`, no GOT slot) | wrong-output (low) | crates/bald-reloc-scan-sparc64/src/lib.rs (`R_SPARC_TLS_IE_HI22 => out.tp_offset`), crates/bald-output-apply-sparc64/src/lib.rs (`R_SPARC_TLS_IE_*` arms) | `a34_s390sparc_04_gnu_initial_exec_relaxes_to_local_exec_in_executables` | failing |
| A34-S390SPARC-05 | GNU mode s390x `-shared`: `larl %rN, w` of a hidden undefined weak symbol keeps `larl` with the link-time distance to 0, so it yields the load base at run time (`if (&w)` taken); GNU ld 2.44 rewrites it to `lay %rN, 0` (`brasl` to `jg .+2`), as for any executable (LLD 23 behaves like bald) | wrong-output (run time) | crates/bald-output-apply-s390x/src/lib.rs `apply` (`R_390_PC32DBL`), site.rs `apply_site` | `a34_s390sparc_05_gnu_larl_of_a_hidden_undefined_weak_symbol_loads_zero` | failing |

Verification: every test fails on `0d6ae9922b`-era main for the stated
reason (run through `/home/user/bald`'s `cargo test -p bald --test
audit34_s390sparc`); the expected outputs were checked against GNU ld 2.44
with the same objects.

A34-S390SPARC-01 has a candidate few-line repair (skip the range check in
`apply_section` when `!layout.lld && (layout.shared || layout.pie) &&
s.interposable(sym)` for the absolute-field types the scan turns into
`loader_word`); it is not committed because the shared `bald` binary could
not be rebuilt with it in this round.
