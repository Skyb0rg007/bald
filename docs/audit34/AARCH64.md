# Audit 34 — AArch64 ELF (AARCH64)

Round 8. Deep dive on AArch64 ELF (little- and big-endian) in both
personalities against GNU ld 2.44 (`aarch64-linux-gnu-ld`, Ubuntu 2.44
cross; 2.42 cross-checked) and LLD 23.1.1, with C programs run under
`qemu-aarch64` against the Ubuntu 24.04 `/usr/aarch64-linux-gnu` glibc 2.39
sysroot (gcc 13 cross).

Tests: `crates/bald/tests/audit34_aarch64.rs`.

| ID | Title | Severity | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-AARCH64-01 | ld.lld mode never relaxes `adrp xN, s; add xN, xN, :lo12:s` (nor a GOT load it relaxed to that pair) to `nop; adr xN, s` when `s` is within ±1 MiB; LLD 23 does by default (`tryRelaxAdrpAdd`) | wrong-output (low; code bytes, same result) | crates/bald-aarch64-got-relax/src/lib.rs, bald-output-apply-aarch64 (no adrp/add rewrite) | `a34_aarch64_01_lld_relaxes_adrp_add_to_nop_adr` | failing |
| A34-AARCH64-02 | ld.lld mode non-PIC: a GOT load (`ADR_GOT_PAGE`+`LD64_GOT_LO12_NC`) of an absolute symbol keeps its slot; LLD 23 relaxes it to `adrp`/`add` outside PIC | wrong-output (low) | crates/bald-aarch64-got-relax/src/lib.rs `relaxed`, bald-reloc-scan-aarch64 `Aarch64::relaxed` | `a34_aarch64_02_lld_relaxes_got_loads_of_absolute_symbols_outside_pic` | failing |
| A34-AARCH64-03 | GNU mode `-shared`: TLSDESC/traditional GD of a thread-local also read with IE keeps `TLSDESC`/`DTPMOD64` records; GNU ld 2.44 merges the models and relaxes GD to IE (AArch64 half of A34-GNUOPTS-17 / A34-I386-02) | wrong-output (low) | crates/bald-reloc-scan-aarch64/src/lib.rs `tls_descriptor`, `general_dynamic` | `a34_aarch64_03_gnu_shared_gd_and_desc_relax_to_ie_when_ie_is_used` | failing |
| A34-AARCH64-04 | GNU mode `-pie`: `adrp`/`add` (ADR/LD_PREL/PREL) naming a library object or function links with COPY / canonical PLT; GNU ld 2.44 and 2.42 refuse ("which may bind externally can not be used when making a shared object") | accepts-invalid (low) | crates/bald-reloc-scan-aarch64/src/lib.rs PC-relative arm (`shared \|\| s.dso().is_none()`) | `a34_aarch64_04_gnu_pie_refuses_pc_relative_references_to_library_symbols` | failing |
| A34-AARCH64-05 | GNU mode non-PIE: an address-taken local IFUNC is `FUNC` at its `.iplt` entry in `.symtab`; GNU ld 2.44 (and x86-64 2.42) keep `IFUNC` at the resolver | wrong-output (low) | crates/bald-layout-assign-locals/src/lib.rs (trailing canonical-IFUNC block not gated on ld.lld) | `a34_aarch64_05_gnu_local_canonical_ifunc_keeps_its_resolver_in_symtab` | failing |
| A34-AARCH64-06 | GNU mode AArch64 `-shared` with initial-exec sets `DF_STATIC_TLS`; GNU ld 2.44/2.42's AArch64 back end never does (x86/ARM/RISC-V do) | wrong-output (low; DT_FLAGS) | crates/bald-layout-dyn-init/src/lib.rs `configure_dynamic_flags` | `a34_aarch64_06_gnu_shared_initial_exec_sets_no_static_tls_flag` | failing |
| A34-AARCH64-07 | GNU mode `-shared`: protected thread-locals and protected `STT_NOTYPE` data bind locally (`TLSDESC`/`TLS_TPREL64` without symbol, `RELATIVE`); GNU ld 2.44/2.42 keep them symbolic (x86-64 2.42 too) | wrong-output (low; dynamic records) | crates/bald-layout-dyn-common/src/binding.rs `preemptible_export_general` (`protected_address`) | `a34_aarch64_07_gnu_shared_protected_tls_and_untyped_data_stay_symbolic` | failing |
| A34-AARCH64-08 | GNU mode `--no-relax`: an executable's IE pair keeps its GOT load and slot; GNU ld 2.44/2.42 relax AArch64 TLS regardless (bald still relaxes TLSDESC) | wrong-output (low) | crates/bald-output-apply-aarch64-site/src/lib.rs (`layout.lld \|\| layout.x86_relax`) | `a34_aarch64_08_gnu_no_relax_still_relaxes_initial_exec` | failing |
| A34-AARCH64-09 | GNU mode `--emit-relocs`: relaxed IE sites are retyped `TLSLE_MOVW_TPREL_G1`/`_G0_NC`; GNU ld 2.44/2.42 keep `TLSIE_*` (its AArch64 back end never retypes) | wrong-output (low; metadata) | crates/bald-layout-assign-relocs/src/lib.rs (`EM_AARCH64 && !lld` retype) | `a34_aarch64_09_gnu_emit_relocs_keeps_relaxed_initial_exec_types` | failing |
| A34-AARCH64-10 | ld.lld mode non-PIC: range thunks are PC-relative `__AArch64ADRPThunk_`/`__AArch64LongThunk_`; LLD 23 uses `__AArch64AbsLongThunk_` (`ldr x16, 8; br x16; .quad`) unless PIC or `--pic-veneer` | wrong-output (low; thunk code and names) | crates/bald-arm-mapping/src/wide.rs, bald-aarch64-encoding thunk writer | `a34_aarch64_10_lld_position_dependent_thunks_are_absolute` | failing |
