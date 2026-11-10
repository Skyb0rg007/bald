# Audit 34 — RELOCATABLERUN (run-time differential of partial links)

Round 18 strict criteria.

Method: random multi-file C and C++ programs (TLS in all four models plus
`-mtls-dialect=gnu2`/TLSDESC and `thread_local` with dynamic init, IFUNC
with function-pointer uses, constructors with and without priorities,
`.init_array.N` and `.ctors`/`.ctors.N` entries, `init_priority`, a
`__start_`/`__stop_` set with `retain`, a `SHF_LINK_ORDER` metadata section
linked to a per-function text section, merge strings referenced at offsets,
commons, weak definitions overridden in other files, weak undefined
references, function-pointer tables, COMDAT templates and inline functions
with static locals, vtables, exceptions thrown and caught across files,
`-g`), compiled per file with random flags (`-O0`..`-O2`/`-Os`, `-fPIC` /
`-fno-pic`, `-ffunction-sections`, `-fdata-sections`, `-fno-plt`
(GOTPCRELX), `-fcommon`, RISC-V `-mno-relax`, LoongArch `-mrelax` /
`-mno-relax`, ARM `-mthumb`, ppc64le `-mcpu=power10`/`-mno-pcrel`/
`-mcmodel=medium|large`; GCC or clang on x86-64). Contiguous groups of
objects were partially linked by bald (GNU and ld.lld personalities), GNU ld
2.42 or LLD 23, sometimes nested (`-r` of `-r` outputs), with random
`--gc-sections` (rooted with `-u` for every defined global), `--unique`,
small `-r` linker scripts, `-x`, `-X`, `--strip-debug`,
`--force-group-allocation`; then final-linked (PIE, non-PIE, static,
static-PIE, or a shared library plus a PIE that uses it) by bald (both
personalities), GNU ld 2.42 or LLD 23 and run. Each run was compared line by
line (every value printed separately) with a direct final link of the
original objects by the reference of the final linker's personality; a
divergence was attributed to bald only if the same pipeline with every bald
step replaced by its reference did not reproduce it, and was then
cross-checked by final-linking bald's `-r` outputs with the references.
Every bald `-r` output was also read with `readelf -a --debug-dump=...` and
compared for warnings/errors with the reference `-r` of the same inputs.
gdb (`break`, `bt`, `finish`, `info args/locals/scope/frame`, `list`,
`ptype`) was compared on GCC and clang `-g` (`-O0`/`-O2`, DWARF 5) programs
for every combination of `-r` linker, final linker, split and option
(`--gc-sections -e main`, `--unique`, `-x`) on x86-64 and i386.
Targets: x86-64 (native), i386 (native, Ubuntu lib32 packages), aarch64,
riscv64, arm (clang + Ubuntu armhf cross sysroot), ppc64le (clang + ppc64el
cross sysroot), loongarch64 (clang + loong64 cross sysroot) under
qemu-user.

| ID | Cat | Title | Location | Test | Status |
|----|-----|-------|----------|------|--------|
| A34-RELOCATABLERUN-01 | C | GNU-mode ARM `-r --unique`: each input's `.ARM.exidx` stays a separate output section, all `SHF_LINK_ORDER` to the one merged `.text` (GNU's ARM `-r` script names `.ARM.exidx`/`.ARM.extab`, so they merge); LLD 18/23 keep one index table per text section, so later objects' functions get no index entry and C++ exceptions through them call `std::terminate` | `crates/bald-layout-bin-core/src/serial.rs` (`orphan` closure: `-r` consults only `named_by_relocatable_script`, which has no target-specific names) | `crates/bald/tests/audit34_relocatablerun.rs::gnu_arm_partial_unique_keeps_one_exception_index_per_text_section` | failing |
| A34-RELOCATABLERUN-02 | A | GNU-mode `-r --unique`: every input's `.ctors`/`.init_array` (and `.dtors`/`.fini_array`) merged into one output section, though GNU's `-r` scripts do not name them and keep one per input; the final link reverses the merged `.ctors` as a whole and moves it before all `.init_array` entries, so constructors of different objects run out of input order (`ctors_b ctors_a init_array_a init_array_b` instead of GNU's and the direct link's `ctors_a init_array_a ctors_b init_array_b`) | `crates/bald-layout-default-names/src/lib.rs` `named_by_relocatable_script` (`EXACT`), used by the `orphan` closure in `crates/bald-layout-bin-core/src/serial.rs` | `crates/bald/tests/audit34_relocatablerun.rs::gnu_partial_unique_keeps_each_objects_constructor_sections_separate` | failing |

Notes:

- A34-RELOCATABLERUN-01: candidate repair (not applied: it cannot be
  checked against a rebuilt binary in this round): in the `orphan` closure,
  for `relocatable` also treat `obj.e_machine == EM_ARM &&
  matches!(in_name, b".ARM.exidx" | b".ARM.extab")` as named by the script,
  as the final-link path already does for other targets through
  `emulation_named`.
- A34-RELOCATABLERUN-02: same list as -01 but the opposite mismatch (names
  bald treats as script-named that no GNU `-r` script names); the two need
  independent repairs (target-aware additions for -01, dropping `.ctors`,
  `.dtors`, `.init_array`, `.fini_array` for -02, checked against
  `ld -r --verbose` of each emulation), so they are listed separately.
  Candidate repair: remove those four names from `EXACT`.
