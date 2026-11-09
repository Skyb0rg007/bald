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
| A34-AARCH64-11 | GNU mode: `-Ttext=<image base>` with anything ahead of `.text` (`--build-id`'s note, `.interp`) is refused ("share a 0x10000-byte page"); GNU ld 2.44/2.42 link it (headers on the page below, one `R E` LOAD), as docs/compatibility.md says bald does (x86-64 too) | rejection | built-in layout `-Ttext` placement; refusal in crates/bald-layout-user-placement/src/lib.rs | `a34_aarch64_11_gnu_ttext_at_the_image_base_with_a_build_id_links` | failing |
| A34-AARCH64-12 | ld.lld mode: `R_AARCH64_TLS_DTPREL64` in `.debug_info` against an imported thread-local writes `0 - PT_TLS address`; LLD 23 writes 0 (GNU ld 2.44 refuses the relocation in debug sections) | wrong-output (low; debug info) | crates/bald-output-apply-aarch64-site/src/lib.rs (`R_AARCH64_TLS_DTPREL64` arm) | `a34_aarch64_12_lld_debug_dtprel_of_an_imported_thread_local_is_zero` | failing |

Verification: every test fails on `0d6ae9922b`-era main for the stated
reason (run through `/home/user/bald`'s `cargo test -p bald --test
audit34_aarch64`); each expected output was checked against GNU ld 2.44
(`aarch64-linux-gnu-ld`, with 2.42 agreeing where noted) or LLD 23.1.1 with
the same `llvm-mc` objects.

Clean (no divergence found): run-time behaviour under `qemu-aarch64` of C
and C++ programs (exceptions, `std::thread`, `thread_local`, IFUNC with
pointer equality, copy relocations, canonical PLT, function-pointer
equality with a library) in `-no-pie`, `-pie`, `-static`, `-static-pie`,
`-shared`, `-mcmodel=tiny`/`large`, `-mtls-dialect=trad`, `-z lazy`,
`-mbranch-protection=standard` (`-cpu max`); TLSDESC/IE/LE/GD/LD
relaxations in executables (bytes identical to GNU ld 2.44, register
choice, slot sharing with IE); IE→LE in ld.lld mode; MOVW
UABS/SABS/PREL G0–G3 checked and NC forms at every overflow boundary;
LD_PREL_LO19/ADR_PREL_LO21/CONDBR19/TSTBR14 ranges and misalignment
(no thunks for them, as in both references); ABS16/32, PREL16/32, PLT32
data-relocation overflow; TLSLE HI12/LO12/LDST and MOVW_TPREL overflow;
TLS alignment up to 4 KiB; GOTPAGE_LO15/GOTOFF_LO15; GOTPCREL32;
PLT/BTI/PAC/BTI+PAC entries and DT_AARCH64_BTI_PLT/PAC_PLT; `-z force-bti`,
`-z gcs=always|never|implicit`, `-z gcs-report*`, `-z bti-report`
diagnostics; BTI landing-pad recognition (`bti c/j/jc`, `paciasp`,
`pacibsp`); IFUNC relocation sets in every output kind; COPY/canonical PLT
sets with `-z now`/`-z nocopyreloc`; DT_AARCH64_VARIANT_PCS;
`_GLOBAL_OFFSET_TABLE_`; GOT relaxation conditions other than A34-AARCH64-02
match LLD 23 (per-symbol: a symbol with any unrelaxable GOT reference keeps
every load, as LLD 23 now does); erratum 835769 and 843419 sites (and
`-r`, which ignores both); big-endian (`-EB`) code, data, PLT and GOT bytes
match the little-endian links and both references; `.note.gnu.property`
merging in `-r`; relocation-offset fuzz at section edges for every
relaxable type (no panics).

Seen, not counted: ld.lld mode leaves `add xN, xN, :tprel_hi12:v` (value 0,
`Rd == Rn`) in place where LLD 23 writes `nop` (encoding only); ld.lld mode
accepts what LLD 23 rejects as unknown (traditional TLSGD/TLSLD,
`TLSLE_ADD_TPREL_LO12`, `TLSLE_LDST*_TPREL_LO12`, `GOTOFF_LO15`); under
BTI, bald's IPLT stubs are 16 bytes (`bti c; adrp; ldr; br`) where both
references write 24; GNU-mode `.got.plt[0]` holds `_DYNAMIC` where GNU
ld 2.44 writes 0 (`.got[0]` has it); in-place addends of symbolic
`-shared` relocations are the link-time values where GNU writes 0;
`--fix-cortex-a53-843419` in ld.lld mode uses GNU's ADR rewrite
(documented); GNU-mode GOT relaxation (documented); `.symtab` of an
executable's undefined import drops the library's
`STO_AARCH64_VARIANT_PCS` bit in both personalities — same line as
A34-PPC64-02 (`Definition::Dynamic` arm writes `st_other: 0`).
GNU ld 2.44 bugs bald does not copy: GNU's LD→LE relaxation ignores TLS
alignment > 16 (`add x0, x0, #0x10` for a 64-aligned block); GNU shares
one tls_index pair between `:tlsgd:v` and `:tlsldm:` (wrong LD result)
and emits a stray `R_AARCH64_NONE`; GNU drops IE addends
(`:gottprel:ev+8` → `TPREL64 ev+0`, LLD 23 too, bald's ld.lld mode
refuses); `TLSLE_MOVW_TPREL_G0/G1` overflow is not checked by GNU (bald
refuses, as LLD); GNU's non-PIE `.dynsym` keeps an address-taken exported
IFUNC as `IFUNC` (breaking pointer equality with libraries at run time;
bald's canonical `FUNC` keeps it); `-z pac-plt` programs SIGILL under
qemu with GNU ld too (glibc does not sign PLT slots).
