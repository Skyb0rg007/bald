> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Frozen regression harness

`prepare.py` restores ten suites from their recorded Git commits and generates
a separate Cargo workspace (`resolver = "3"`). The original selection remains
20 methods from `c3267934eb`. Original suite bytes are identical at the build
baseline `2e24b60d54`; the later GNU PE preservation suite comes from
`93bfe3cfde`. `manifest.json` records each source, canonical/adapted SHA256,
and exact installation-path substitutions. Assertions, flags and test data
remain unchanged. Generated suites and binaries are not stored here.

The default run attempts the selected 20 and five preservation methods.
`--all` attempts **50 exact methods**: 20 selected and 30 preservation methods.
It includes all methods in the original eight suites, the three older
`audit42_script` methods, and the single later GNU PE data-auto-import method.
The other seven methods in that later source file are outside this gate.

One original selected method retains a known invalid, layout-dependent oracle:
`gnu_static_empty_aligned_insert_after_rodata_keeps_rodata_read_only`.
GNU 2.44 can produce the same writable LOAD/no-RELRO result when ALIGN creates
nonzero padding. [Reference controls](../script-alignment-oracle/README.md)
retain that evidence. The method and its failure remain unchanged and are
never counted as a pass or a product repair. Consequently, the full gate can
report 49 passing methods plus this one separately classified failure;
`run.py` deliberately returns nonzero for any failure.

Run from the repository root after installing the authenticated tool SDK:

```sh
source /workspace/.bald-tools/env.sh
source /workspace/.bald-tools/newest20-sdk/env.sh
harness="$PWD/scripts/results/newest20-2026-11-12/harness"
python "$harness/prepare.py" --root "$PWD" --sdk /workspace/.bald-tools/newest20-sdk
CARGO_TARGET_DIR=/tmp/newest20-harness-target cargo test \
  --manifest-path "$harness/Cargo.toml" --locked --no-run \
  --message-format=json > /tmp/newest20-harness-artifacts.jsonl
python "$harness/run.py" --binary /absolute/path/to/bald \
  --label candidate --log-dir /absolute/path/to/results \
  --artifacts /tmp/newest20-harness-artifacts.jsonl --all
```

`--suite NAME` restricts execution without changing the frozen selection.
The binary override is runtime-only, so baseline and candidate use the same
compiled test executable. Summaries record binary and harness executable
hashes, lockfile hash, source manifest, individual logs and prerequisite results.

`preflight.py` blocks missing or unusable tools before tests run. Requirements
include both x86-64 and i686 MinGW assemblers/dlltool (the latter are silent
Audit34 guards), functional clang COFF emission, AArch64/RISC-V/PPC compilers
and emulators, Node, Wine, LLVM utilities, GNU ld 2.44 references, genuine
LLD 23 or newer, and a loadable libLTO. The packaged dynamic QEMU executables
have `qemu-*-static` aliases matching the original test names; their actual
versions and SDK provenance are recorded separately. No tool skip or
zero-executed test is accepted as a passing case. Native LTO is required via
`BALD_REQUIRE_NATIVE_LTO=1`; the original bitcode assertions still execute.
