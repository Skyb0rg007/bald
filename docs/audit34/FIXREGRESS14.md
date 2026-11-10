# Audit 34 (round 17) — FIXREGRESS14: regressions and incomplete repairs after FIXREGRESS13

Current repair status (2026-11-10): FIXREGRESS14-01 is fixed in `cbddef8161ed09687366cd9481ec0475ad531bf4` through the combined batch and concurrent upstream COFF repair; see the [repair and verification report](open18-2026-11-10/README.md). The separately mentioned SCRIPTRUN-05 settling defect is also covered there. Original finding-time observations and counts below remain historical.

Round 17 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Every probe value was compared individually (exit codes and
printed values per case, no hashes).

**Result: 1 distinct strict-criteria bug (A), not fixed.** It is an
incomplete repair: `0dfbb81e7d` turned NONELFREGRESS-02's refused link into
a link that keeps the wrong weak default. Its own runtime assertion never
ran, because wine aborts whenever `TMPDIR` is set (see "Harness note"). No
other source commit after `3dee9e1b84` introduced a strict-criteria
regression.

| ID | Cat | Title | Severity | File:function | Test | Status |
|----|-----|-------|----------|---------------|------|--------|
| A34-FIXREGRESS14-01 | A | COFF LTO (lld-link and MinGW ld.lld, `-flto` and `-flto=thin`): two bitcode modules with the same weak default next to a native inline copy. bald keeps the first module's definition and LLD 23 keeps the last, so the program exits 41 where LLD's exits 42, and the reverse when the order is reversed | wrong-output | `bald-pe-lto-support/src/symbols.rs`:`bindings` (`weak_winners` = earliest module) with `bald-pe-driver-lto/src/weak.rs`:`Selection` | `crates/bald/tests/audit34_fixregress14.rs::a34_fixregress14_01_lto_equal_weak_defaults_keep_lld_s_winner_beside_a_native_inline_copy` | fixed ([verification](open18-2026-11-10/README.md)) |

The test was compiled with rustc 1.99.0 against support crates built in
this worktree. It was run against `/home/user/bald/target/debug/bald`
(`bb60f0066a`) and fails for the stated reason in all 8 cases (2 drivers ×
2 LTO modes × 2 input orders). LLD 18.1.3 gives the same exit codes as
LLD 23.1.1. Without the native `n.obj`, bald agrees with LLD.

## Part 1: commits after `3dee9e1b84`

`git log 3dee9e1b84..origin/main -- 'crates/*/src/**'` lists 56 commits (6
of them merges). There are two groups:

- Repairs of the round-16 reports (kevinheavey, plus `032f1bae64`
  by Claude): LLDINSERT-01..04, LTOXARCH-01/02, RELROALL-01/02,
  DATARELRUN-01/02, FIXREGRESS13-01/02, R34SCRIPT-01..06,
  NONELFREGRESS-01..05, ELFREGRESS-01..03, and the address-space headroom
  change (`555114568f`).
- Performance work (kevinheavey): the A64 GOT-reach walk is limited to
  large-symbol files in short images (`bb60f0066a`); archive members are
  recorded in the background (`027f46ef38`); merge strings are validated
  once (`48d6d4d86f`); export visibility is tested first (`971e27c005`);
  settled headers are skipped in the post-ICF walk (`a95d2ca5e3`); the
  pre-layout classification is kept across ICF alignment (`62ff4fc25e`);
  teardown and cache changes (`01ae9261a9`, `561bf7433f`, `027f46ef38`);
  merge-prescan deduplication (`6d8f55ae68`); faster and wider re-placing
  patches (`a8462df4b1`, `eeecf5f0e6`); serial `.symtab` order for small
  links (`ba7d2a156f`).

### Round 10–16 strict test files on `bb60f0066a`

Every strict file was run under `strace -f -e execve` with `--nocapture`:
BACKENDOPTS, BERUN, CCFLAGS, DEFSCRIPTT, DYNRUNARCH, EHRUN, FARRUN,
FIXREGRESS7/8/9/11/13, IFUNCRUN, IFUNCRUN2, INSERTRUN/2/3, LLDSCRIPTRUN,
LOADERSEM, LTORUN, MERGERUN, PERUN, PREEMPTRUN, RELOCRUN, RRUN,
SCRIPTRUN/2, SYMRUN/2, TLSRULES, TLSRUN and WEAKRUN. Round 16's LLDINSERT,
LTOXARCH, DATARELRUN and RELROALL were run too, and so were the round-16
regression files ELFREGRESS, NONELFREGRESS and R34SCRIPT (39 files in all).

- No tool was missing. Two partial skips were closed with downloaded
  loaders. IFUNCRUN-01's ELFv1 PIE half used `libc6-ppc64-cross 2.39` via
  `BALD_TEST_SYSROOT_PREFIX`. DATARELRUN-02's ppc64le run ("not run:
  ppc64le loader") used `libc6-ppc64el-cross 2.39` via
  `BALD_A34_SYSROOT_PPC64LE`. Both pass.
- The only unresolved execs are wine's own preloader probes.
- Everything now passes except SCRIPTRUN-05, which still fails for its
  recorded reason. Every test FIXREGRESS13 listed as failing (EHRUN-01,
  WEAKRUN-01, BACKENDOPTS-01..03, FIXREGRESS11-01/02, IFUNCRUN2-01,
  INSERTRUN2-01..04, INSERTRUN3-01..08, LLDSCRIPTRUN-01..03, MERGERUN-01,
  TLSRULES-01/02) passes now, and so does every round-16 test. The test-file
  edits after `3dee9e1b84` were reviewed: they add variants and none
  weakens an assertion.
- PERUN and NONELFREGRESS pass only vacuously while `TMPDIR` is set (see
  below). Run without it, PERUN passes and NONELFREGRESS's
  `lld_lto_two_weak_defaults_next_to_a_native_inline_copy_link` fails
  (`left: Some(41) right: Some(42)`), which is A34-FIXREGRESS14-01.

### Repairs since round 16: neighbour probes (programs run)

- **A34-LTOXARCH-01** (`a2ed5ef53f`): clang fat LTO objects with GNU ld +
  LLVMgold. These were checked as a plain object, an archive member, a
  `--whole-archive` member, and before, between and after other inputs.
  `.init_array` order matches GNU ld 2.42 in all 7 orders.
- **A34-LTOXARCH-02**: COMMON overridden by a shared library's initialized
  definition. Checked on x86-64 and AArch64 (qemu), PIE and non-PIE,
  `-flto`, fat and non-LTO. All print `547`, as GNU ld 2.42 does.
- **A34-DATARELRUN-01**: a read-only pointer under `-z notext` to a
  copy-relocated object and to a canonical-PLT function. Checked on x86-64
  and AArch64 (qemu), GNU and ld.lld modes, PIE, RELR and non-PIE. All
  match GNU ld 2.42 and LLD 23.
- **A34-FIXREGRESS13-01**: re-placing relinks (scratch on ext4) of objects
  that read `etext`/`_etext`/`__etext`/`__executable_start`, read
  `edata`/`end`/`__bss_start`, or walk `__ehdr_start`'s PT_LOADs. Checked
  PIE and non-PIE. Each relink either declined or re-placed, and every
  relinked program equals the full link and GNU ld (42).
- **A34-FIXREGRESS13-02**: an `.eh_frame_hdr` payload in a shared library
  (GNU and ld.lld modes, and as read from a library through an exported
  executable symbol), and on AArch64 PIE, non-PIE and static-PIE. All read
  64 bytes, as the references do.
- **A34-NONELFREGRESS-02** (`0dfbb81e7d`): incomplete. See
  A34-FIXREGRESS14-01.

### Older program-executing tests for the touched crates

These were run under the same harness: the AArch64 suites `aarch64`,
`aarch64_{runtime,relocs,veneers,gnu_forms,tls_ifunc,tls_trad,features}`,
`audit10_instr` (HWASan tagged GOT loads), `audit7_aarch64`,
`aarch64_relative`, `audit34_aarch64` and `elf_lit_aarch64`. Also:
`elf_replace`, `elf_fast_relink`, `elf_fast_relink_safety`,
`elf_relink_fuzz`, `elf_gc_icf`, `elf_icf_address`, `elf_eh_frame`,
`elf_icf_*` (8 targets), `icf_relocation_values`, `elf_merge_*` (3),
`incremental_archive_{selection,member_views}`,
`elf_archive_speculative_replay`, `audit16_incrfuzz` and
`elf_allocator_startup`. All pass except the stale cases below:

- `aarch64_relocs::undefined_weak_thread_local_is_at_the_thread_pointer`
  ("wt-desc-pie": `0 0`, expected `1 1`) is a stale expectation since
  `118ffdb447`. It passes `-z nodynamic-undefined-weak` on AArch64. GNU ld
  2.42 ignores that switch there ("warning: -z nodynamic-undefined-weak
  ignored") and its program also prints `0 0`.
- `aarch64_runtime::relr_keeps_misaligned_relative_sites_in_rela_dyn`
  expects 3 `R_AARCH64_RELATIVE`, and bald writes 2. The 2-byte-aligned site
  goes to `.relr.dyn`, as LLD packs any even offset in a section aligned to
  at least 2. The program prints the expected `0 0 / 1 1 / 2 2`. This is a
  stale expectation.
- `aarch64_tls_ifunc::tls_initial_exec_got_slot` finds no `adrp`. bald
  relaxes IE to LE under `--no-relax`, byte-identical to GNU ld 2.42 for
  the same objects. The TP offset is correct (0x10). This is a stale
  expectation.
- `elf_replace::edits_with_debug_information_are_re_placed` is the known
  gdb-under-strace artefact. It passes without strace.
- `elf_fast_relink_safety::renamed_inputs_whose_names_reach_the_output_relink`
  is FIXREGRESS13's stale `INSERT AFTER .data` expectation.
- `elf_relink_fuzz` (x86-64 PIE, x86-64 shared, AArch64 shared; seed 1)
  is FIXREGRESS13's harness artefact. `--pack-dyn-relocs=relr` without
  `GLIBC_ABI_DT_RELR` makes glibc 2.39 refuse the program, and LLD does the
  same.
- `elf_allocator_startup` skips under strace ("ptrace is unavailable"), so
  it was re-run without strace. Its 3 tests pass. bald also links and runs
  a program under `ulimit -v` of 600 MB, 800 MB, 1.2 GB and 4 GB
  (`555114568f`).
- The tests that need the coarse-time FUSE mount or `arm-linux-gnueabihf-as`
  print "skipping", because those tools are absent.

### AArch64 GOT reach and large symbols (`bb60f0066a`)

The change skips files without a large symbol value when every large
value in a short image belongs to a local. A local can be loaded only from
its own file, and a short image keeps every in-image target in ADRP reach,
so the skip looks sound. Absolute symbols are never relaxed. Probes under
qemu (glibc 2.39) used GNU and ld.lld modes, `-O0`/`-O2`, PIE and
static-PIE. Programs combined a 5 GiB `.bss` with a global behind it, near
and hidden globals, a HWASan-style tagged global alias (`.set g_tag, g_raw
+ 0x3b00000000000000`) loaded through the GOT from another file, and a
compiler-rt-style object with a large local constant. Both the long image
and the short image that takes the new skip path print the same values as
GNU ld 2.42 and LLD 23.1.1. `--defsym` large absolute symbols loaded
through the GOT are also correct.

## Harness note (not counted)

wine 9.0 aborts with `free(): invalid pointer` (no exit status) whenever
`TMPDIR` is set to any value. `bald_test_support_pe::pe::pe_command` users
that compare two statuses then see `None == None` and pass without running
either program. Round 16's repair notes validate with `TMPDIR=/dev/shm`. Run
wine-based checks with `TMPDIR` unset, or clear it for the wine child as
the new test does.

## Seen, not counted

- GAS encodes a GOT load of a local absolute symbol
  (`adrp x0, :got:LOCAL_ABS`) against symbol 0 with the value as the
  addend. GNU ld 2.42 loads 0 (non-PIE) or the load base (PIE), LLD 23
  refuses, and bald loads 0. These are malformed-ish inputs with no
  reference agreement.

Downloaded references (scratch, deleted after use): `libc6-ppc64-cross
2.39`, `libc6-ppc64el-cross 2.39` (Ubuntu).
