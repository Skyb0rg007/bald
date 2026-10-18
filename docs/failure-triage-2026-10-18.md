# Failure investigation, October 18, 2026

The exact-duplicate sweep exposed 20 failing tests. Reproducing them against
the CI toolchain corrected the initial diagnosis: **one is a linker bug;
the other 19 are reference-version, fixture or environment failures.** The
11 ELF layout mismatches pass with unchanged production code against GNU ld
2.42, the reference supplied by CI's Ubuntu 24.04 runner. This environment's
GNU ld 2.44 uses different layout policies.

## Confirmed PE linker regression

An archive initially supplies `foo` from `a.o`, returning 41. After an object
edit and archive reordering, the first indexed provider becomes `b.o`, which
returns 42. The incremental linker incorrectly treated the old object's entire
address range as released, even though the edited object still defined `foo`.
It could patch the old definition and retain 41 instead of selecting 42.

Building and running the same reproducer at both historical revisions identifies
the introduction exactly:

| Revision | Edited/reordered incremental result | Fresh result |
| --- | --- | --- |
| `7f2555201`, parent | 42 | 42 |
| `dd5e8415e`, October 6: “Pull new archive members into re-placing PE patches” | **41** | 42 |
| Fixed production code, `57b8acf12` | 42 | 42 |

The fix distinguishes definitions that actually disappear from definitions
retained by edited members. It also checks the first indexed provider for
COMDATs when the index lists only one provider per symbol. Newly needed members
can still be pulled when an old object actually gives up a definition.

The earlier October 18 fix, `3cd56ef78`, covered member order and duplicate
provider chains but left this single-provider-index case open. Its fixture
also assumed `llvm-ar` would emit GNU format. LLVM 22 chooses COFF format for
COFF inputs and omits duplicate providers from its index, breaking that fixture's
two-provider assertion. Tests now explicitly generate GNU archives and also
construct valid single-provider indexes deterministically, covering strong and
COMDAT definitions, edited/unchanged members and all three PE architectures.

The [portable reproducer](../scripts/results/failure-triage-2026-10-18/reproduce-pe-provider.py)
accepts a Bald binary and exits nonzero when incremental/fresh results differ.
It needs LLVM 22 for the native COFF archive writer. Recorded outputs include
binary hashes:
[parent](../scripts/results/failure-triage-2026-10-18/pe-parent.json),
[first bad commit](../scripts/results/failure-triage-2026-10-18/pe-introduced.json),
[fixed](../scripts/results/failure-triage-2026-10-18/pe-fixed.json).

## Other failures and their origins

| Failing tests | Cause and origin | Resolution |
| --- | --- | --- |
| 11 ELF layout comparisons | GNU ld 2.42/2.44 differ in COMMON/SUBALIGN alignment, note placement, empty backend cursors and dynamic sizes. These tests were added October 11–12 against 2.42; no Bald regression was demonstrated. | Allow an explicit `BALD_REFERENCE_GNU_LD`, and validate using the same 2.42 reference as CI. |
| ELF alias DSO loader | Fixture added in `ab0531b11` on October 11 lacked `.note.GNU-stack`. GNU ld requested an executable stack, and this host rejected `dlopen` with “cannot enable executable stack as shared object requires”. | Add the non-executable-stack annotation and print `dlerror()` on load failure. Fixed in `e0da8a955`. |
| PE archive index-priority fixture | The two-provider GNU-index assumption entered with `3cd56ef78` on October 18; LLVM 22's COFF index has one provider. | Specify GNU format for the fixture and test both index policies. Fixed in `57b8acf12`. |
| Three PE build-ID display assertions | Byte-list expectations entered with `3995a480b` on October 13, then `55b135d99` and `113502742` on October 14. LLVM 22 prints canonical GUIDs instead. | Accept both exact representations of the same GUID, preserving its value check. Fixed in `e53b25096`. |
| RISC-V weak-call display assertion | Raw-byte spelling entered with `0977ecf25` on October 9. LLVM 22 prints whole instruction words. | Check the same exact instruction encoding in either representation. Fixed in `e53b25096`. |
| Two GCC `-m32` cases | This host lacked multilib startup files/libraries; its kernel also cannot directly execute i386 binaries. The test cases entered in `0bec51616` and `ccb376f1b` on October 10. | Provision the 32-bit compiler/runtime files. `BALD_TEST_I386_QEMU` permits running the program through an emulator on such kernels. No linker fix was needed. |

The semantic-text fuzzer's seed-42 GNU DSO load failure had the same missing
stack annotation. Its fixture originated on August 15 in `946876a03`; it is fixed alongside
the Rust fixture, and the loader now prints the actual error.

The [per-test record](../scripts/results/failure-triage-2026-10-18/original-failures.json)
contains all 20 original test names, introduction commits, classifications and
fix commits. A test-introduction commit is distinguished from the confirmed
linker-regression introduction; tool/environment failures do not imply a first
bad Bald production commit.

## Reproduction setup

For strict script-layout comparisons, use GNU binutils 2.42, matching CI:

```sh
export BALD_REFERENCE_GNU_LD=/path/to/binutils-2.42/bin/ld
cargo test --locked -p bald --test elf_linker_script_semantics
```

Other tests retain their normal host linker selection. An invalid explicit
reference fails visibly instead of skipping the suite. Keep the reference's
shared-library dependencies available, or use a wrapper that sets its library
search path. The reference override changes the comparator, not Bald's output.

The cross-architecture tests require a complete GCC multilib installation,
including headers, startup objects, libraries and a usable 32-bit interpreter.
On an x86-64 kernel without i386 execution support, also set:

```sh
export BALD_TEST_I386_QEMU=qemu-i386
```

This environment validated with GNU ld 2.42, LLVM 22.1.8, GCC 14.2, glibc 2.41
and QEMU i386 10.0.13. The 32-bit cases execute through QEMU rather than being
skipped. Other unavailable cross toolchains retain their existing availability
checks.

## Final validation

- **316 tests passed, zero failed** across the five originally failing suites:
  ELF cross-architecture (24), linker-script semantics (143), archive selection
  (6), PE options/debug (100) and RISC-V64 (43).
- The focused PE gate passed 126 tests, including 120 tests outside those five
  suites, plus the streaming archive-proof unit test.
- After incorporating concurrent changes from `main`, **38 integration checks
  passed**: the new cold-relocation metadata suite, cross-architecture and
  archive-selection suites, and four representative script-layout/runtime cases.
  Native Mach-O archive format remains covered alongside both PE index policies.
- Workspace Clippy passed with all targets/features and warnings denied. Locked
  fuzz-target checks, formatting and repository guards passed. The exact scanner
  still reports only the 18 intentionally retained matches.
- The seed-42 semantic-text smoke run passed 35 cases. The integrated PE
  reproducer returns 42 for both incremental and fresh links. Replacing the old
  binary at the same path also rejected its stale cache and rebuilt value 42
  with unchanged inputs.

An earlier broad run exhausted process slots because this container's PID 1
does not collect exited children. After collecting 32,357 exited children, the
complete clean gate ran with a local Bald adapter supplying `--no-fork
--threads=1` and four Rust test threads per suite. This changes process/thread
scheduling; assertions, case matrices and layout policies remain intact. The
production fork behavior was not changed.

The 316-test gate used production code through `ce3105b78`; the later 38-check
gate and PE reproducer used integrated `main` through `dc0f04cd8`. The
[validation receipt](../scripts/results/failure-triage-2026-10-18/validation.json)
records both gates and links to compressed logs in the same directory. An
[integrated reproducer receipt](../scripts/results/failure-triage-2026-10-18/pe-integrated.json)
records its binary hash and results after merging the concurrent fixes.

A final concurrent update, `6c1eeb83f`, added `aho-corasick` to
`bald-symbol-pattern` without updating the separate fuzz lockfile. Refreshing
`fuzz/Cargo.lock` added that package and dependency edge; the locked all-target
fuzz check then passed on the newer source tree. The receipt includes this
follow-up and its log.

## Additional fixtures found during the complete near-match review

The larger regression run found three further fixture/environment assumptions:

| Test | Evidence and origin | Resolution |
| --- | --- | --- |
| `icf_reporting_keep_unique_and_segment_shaping` | Its input had code and no read-only data, so both segment modes legitimately produced the same number of LOADs. The assertion and fixture appeared in `3afaf7edeb` (August 26). The pre-refactor binary reproduces the same result. | Add an explicit read-only contribution before comparing segment counts. |
| `start_lib_objects_are_taken_only_when_needed` | The `-T` script placed `.text` at address zero. Both the current and pre-refactor binaries linked it successfully but execution faulted; choosing `0x400000` yields the expected exit code 5. This script entered in `d10f52dd12` (October 14). | Give the executable fixture a mapped user-space base; retain every lazy extraction/symbol assertion. |
| `an_empty_phdrs_load_keeps_a_congruent_offset_and_loads` | Its assembly/explicit PHDRS fixture omitted a non-executable GNU stack declaration. This host's loader refuses the DSO with “cannot enable executable stack as shared object requires”. The fixture entered in `10aa4b6d58` (October 14). | Mark the input stack non-executable and explicitly declare `PT_GNU_STACK FLAGS(6)` in both PHDRS variants; retain the empty LOAD congruence and runtime checks. |

Two large streamed-build-ID tests also exhausted this environment's separate
8.8 GiB `/tmp` filesystem during parallel suite execution. Both passed in the
unchanged implementation when rerun with a workspace-backed `TMPDIR` and one
test thread. No production linker correction was needed for these failures.
