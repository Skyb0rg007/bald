# Audit 34 round 17 repairs and verification

This pass starts at `4864b8ef41`. Initial pulled main was `bb60f0066a`;
later syncs also include reports through **`4b63f534c6`**, the fixed cutoff for this pass, and concurrent
library-search, merge-prefault and GCC settlement changes.

The first two later audit publications identify no new distinct failure:
RUSTCROSS explicitly reports no bugs, and the round 16 summary repeats twelve
findings already repaired before the task baseline. That stale summary status
is corrected without changing the historical bug counts. A later report does
identify a constructor-priority bug, addressed below. Independent source review
also found the AArch64 regression in the newest optimization.

## AArch64 script-defined GOT target

Independent review found a new regression in `bb60f0066a`. In GNU mode,
a GOT load of a far script-defined symbol was refused when an unrelated
object contained a large local absolute symbol. GNU ld 2.44 and the exact
`4864b8ef41` binary link and run the same inputs successfully. Numeric
`--defsym` and the LLD personality are neighboring cases that already worked.

The local-symbol optimization checked raw input symbol values. A linker-script
assignment has no such input value, so it incorrectly proved that only the
object containing the large local constant could need the far-target walk.
The repair checks existing effective script-assignment names for resolved wide
values. Such a value enables the reach check and prevents that file filter.
This also handles a far script target without an unrelated large input symbol.
The inverse case also failed: a short-span image at a high address loading a
low script value. The existing image-bound traversal now prevents the local-
only shortcut for high-address images, including low native absolute targets.
Ordinary low-address links retain the shortcut; no whole-symbol scan is added.

## OVERWRITE_SECTIONS constructor priorities

`a8d3927e01` reports LLD-mode constructors and destructors running in input
order with an OVERWRITE_SECTIONS-only script. Genuine LLD 23.1.1 prints
`abcd|CBA`, while bald printed `cabd|A\nCB` for non-PIE, PIE and static
executables. The script did not describe the init/fini arrays.

The linker treated ownership of output addresses as ownership of init-array
ordering. An overwrite-only script still uses LLD's default priority order.
The repair distinguishes those policies consistently in serial collection,
parallel classification and the existing priority-sort decision. GNU and
full-SECTIONS behavior are retained; the existing sorting pass does the work.
Claimed init/fini arrays are priority-sorted within each input-description
clause in the existing script-ordering loop. Separate clauses and equal-
priority ties retain their order. Legacy ctor/dtor lists use the verified
first-clause rule and existing CRT begin/end ranks, preserving their sentinels.

## Later report batch

The additional reports are included in the same pass:

| Area | Repair |
|---|---|
| INSERT page permissions | Use the existing LLD segment-boundary policy during dot-ALIGN replay. RO and executable sections that share a LOAD no longer acquire an artificial page boundary that overlaps the writable LOAD. Execute-only and RELRO boundaries remain distinct. |
| COFF weak IR definitions | Select the last equal non-COMDAT weak IR definition, matching LLD even beside a native inline copy. Existing module traversal and localization are reused. Runtime tests now require actual reference exit codes, rejecting Wine load errors and absent exits. |
| GCC LTO resolution | Preserve compact-summary visibility and merged COMMON constraints; retain original input timing for COMMON demand and DSO retention. Members loaded during the modeled plugin rescan no longer preempt IR before code generation, and their references see already-read shared definitions. The earlier probed-member settlement repair was supplied upstream. |
| Incremental weak binding | Check unchanged input references only for genuinely new definitions, including weak undefined names absent from the output symbol table. |
| Incremental IFUNC removal | Decline changed IFUNC-defining inputs before canonical-PLT ownership filtering can lose their resolver effects. |
| Incremental bounds | Include `__etext` in the existing live-boundary proof. The regression forces real sectioned re-placement instead of passing through an unrelated alignment fallback. |
| Incremental donated functions | Record rare cross-object ownership transfers and check overlapping storage on subsequent edits. First donation and unrelated later edits keep their fast paths; ambiguous overlapping edits fall back. State format 10 invalidates older ambiguous ownership records and combines the upstream dynamic-export state safely. |
| Incremental DSO visibility | Rebuild when new visible definitions interpose on a DSO or dropping a hidden reference changes the required dynamic namespace. Ordinary private changes retain fast patches. Added-definition checks inspect actual relocations in retained unchanged sections, preserving patches when references exist only in discarded code. |
| i386 TLS text words | Preserve the required RELATIVE relocations for own-TLS IE GOT-address fields in LLD mode under `-z notext`. |
| Load-bias anchors | Give hidden synthetic dynamic anchors a name, with matching string offsets and hashes, preserving symbol indices and required loader words. |

Before-fix evidence uses immutable `bb60f0066a` or `4864b8ef41` executables
for unchanged paths. The intermediate sync build was abandoned after running
out of overlay space; it is not reported as a passing baseline.

Real Wine 10 verifies the PE result: sixteen reference runs return the required
41/42 codes; eight native-inline candidate cases choose the wrong winner, while
eight no-native controls agree. The Wine prefix is prewarmed with detached
standard streams so startup services cannot hold captured test pipes open.

The i386 runtime uses an explicit private glibc loader under QEMU because the
host kernel cannot execute IA32 binaries. GNU ld and genuine LLD both run the
original program successfully; bald's LLD output crashes and lacks two RELATIVE
records. The repaired test requires both RELATIVE and both TPOFF records.

Debian GNU ld 2.44 accepts the original nameless load-bias anchors, including
forced-reference consumers, unlike the refusal reported with Ubuntu GNU ld.
That consumer-refusal claim was not reproduced here. The no-nameless-global
metadata check fails before the repair; its fix preserves all 4/1/1/1 required
relocation words in the four architecture variants.

## Audit 35 reports through the cutoff

The later reports add these repairs:

- GNU COMMON resolution uses actual copy sites on AArch64 and RISC-V, preserving GOT-only tentative storage. Hidden/protected declarations can reopen a COMMON displaced by a library so the following weak archive definition is extracted. Later hidden definitions retain their original input position.
- GNU LTO retains original COMMON, weak-definition, and library chronology across code generation. Sparse metadata records only names with relevant collisions; native strong definitions and unrelated links keep the existing paths. Promoting an extracted native member to an eager summary preserves its plugin-rescan boundary in existing structure padding (the summary remains 88 bytes).
- GNU PROVIDE activation follows source order even when values await layout. An earlier INSERT-provided value remains accepted, and DEFINED observes current layout evidence. The existing convergence and lexical loops perform the work.
- PE auto-export excludes weak fallback aliases and artificial GNU `.refptr` names. The explicit default-exclusion override remains supported. Actual Wine execution verifies weak-definition selection.
- Mach-O incremental patches retain declaration strength for dead-only imports, recompute library weakness when the last dead weak reference disappears, and preserve those facts through a subsequent edit.
- Empty allocated AArch64 sections participate in existing GOT reach bounds, and explicit addresses for empty input sections retain normal alignment padding. Nonallocated empty sections remain controls.
- LLD `--why-extract` keeps the immediate recursive referrer and emits completion order within each visible archive frontier. Independent roots and future lazy archive reads keep their order. Its added bookkeeping runs only when diagnostics are requested.

The incremental IFUNC proof includes canonical function symbols whose resolver identity survives only in IRELATIVE addends. Resolver ownership is collected during the existing image-relocation decode; changing its executable range forces a full link. An unchanged IFUNC owner permits unrelated safe patches.

## Verification

On exact pulled main `bb60f0066a`, the prior 32-test audit set plus all
INSERTRUN2/INSERTRUN3 tests pass: **44 tests in 13 targets, zero skips**.
These checks require real compiler, assembler, linker and emulator tools.
The five RELRO cases described as still failing in the new summary all pass.
Genuine clang fat LTO is also verified, replacing the stale unverified note.

Independent reference checks retain both baseline and latest-main evidence:

- SH-4: sixteen GNU/candidate pairs, thirty-two real outputs, including
  before/after GOT, lazy/now, static/PIE/non-PIE/shared calls. All writable
  stores run under QEMU and print `13`.
- SPARC64 and m68k: seven GNU-qualified loader-range cases, fourteen links.
  Inserted sections remain outside the respective loader-protected pages.
  These checks do not claim runtime execution.
- PPC64: all 120 GNU-writable structural cases pass on latest main across
  LE ELFv2, BE ELFv2 and BE ELFv1. Twenty-four eager-PLT contrasts that GNU
  itself protects are excluded from writable-program claims. Twenty valid
  PPC64LE GNU/candidate writer pairs also run successfully under QEMU.

The final runtime matrix also covers one-thread collection, four-thread
classification forced by 8,192 harmless input section headers, explicit
array descriptions and sort controls, full-SECTIONS ordering, INSERT
augmentation, and legacy array words.

Final source commit **`6649d61f6f`** passes **88 audit tests in 25 targets,
zero skips**, with debug assertions enabled, debug information disabled, and
incremental compilation disabled. The exact unified binary SHA-256 and counts
are retained in `final-candidate.json`. The additional merged incremental suite
passes all 35 tests, bringing the integration total to **123 tests without skips**. Focused checks cover resolution chronology, source identities,
IFUNC resolver ownership, state round-tripping, export exclusions, and diagnostic
completion ordering.

The final script harness passes 12 GNU-reference pairs, and the extraction
report harness passes 12 genuine LLD comparisons. Six Mach-O patch cases match
both cold bald and genuine LLD, with genuine patch completion and second-edit
persistence controls. The repaired PE tests require real Wine exit codes.

The retained `run-audits.sh` invokes the complete audit set and rejects skips;
provide the actual tools and sysroots described by the tests, optionally through
`BALD_AUDIT_ENV`. No CI workflows were dispatched.
After recording that snapshot, concurrent main commits `6869c91c72`,
`dca40dac27`, and `3a05be2e9e` added shared-TLS patching, broader C++ debug
support, and initializer-array placement. They were merged at `d5ace0f106`.
The merged binary passes the same **88 audit tests** and the now expanded
**38-test incremental suite**: **126 integration tests, zero skips**.
`latest-merged-candidate.json` identifies that binary and the matching logs.
The report cutoff remains unchanged. Performance measurements below remain
specific to source `6649d61f6f`, preceding these concurrent additions.

## Performance assessment

The exact production source at `6649d61f6f` was verified across all 3,602
production/build files against the optimized build tree. Nine optimized native
smoke tests pass without skips. The preplanned three-workload protocol
completed 3,960 timed links, and every generated AArch64 program exited 42.
It compares initial main `bb60f0066a` with the repair snapshot, including
concurrent upstream changes.

Results are mixed: point estimates range from about **1.1% faster to 2.7%
slower** across the main run and three independent executable-copy sets.
Three of twelve intervals are above parity, in different workloads/sets.
A small systematic cost around 1–3% remains possible; these data do **not**
establish zero regression. All results, individual samples, plans, hashes,
uncertainty and the separately labeled post-hoc analysis are retained in the
[performance report](../../scripts/results/audit34-round17-2026-11-10/perf/README.md).
No outcome-based reruns or favorable-set selection were used.

The source preserves ordinary GOT-filter shortcuts, uses sparse GNU LTO
collision history, retains the 88-byte LTO summary size, limits diagnostic
bookkeeping to requested reports, and preserves safe incremental patch paths.
The benchmark qualifies three static ELF workloads on one host; LTO,
incremental, shared, other-format, default forked-mode and other-thread-count
performance remains outside this timing sample.

All scripts and logs are in the [results directory](../../scripts/results/audit34-round17-2026-11-10/).
