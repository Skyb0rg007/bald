> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# GNURES native cases 01, 02 and 08

All three exact regression methods pass with real GNU ld 2.44 references,
without tool or sysroot skips. The frozen earlier cohort candidate fails
all three methods; its runtime results are recorded in `before-*.log`.
Case 01 additionally checks real direct-copy accesses (non-PIE) on AArch64
and RISC-V, preserving the DSO initializer while GOT-only PIE accesses keep
COMMON storage. `reference-01-direct.log` qualifies both positive controls.

The test helper accepts existing cross-root environment variables and
configurable reference linker paths, so `/opt/bald-test` and `/usr` symlinks
are unnecessary:

```sh
source /workspace/.bald-tools/round17-env.sh
export BALD_A35_GNU_LD_AARCH64=/workspace/.bald-tools/cross/usr/bin/aarch64-linux-gnu-ld
export BALD_A35_GNU_LD_RISCV64=/workspace/.bald-tools/cross/usr/bin/riscv64-linux-gnu-ld
BALD_A35_GNURES_REFERENCE=1 cargo test --locked -p bald --test audit35_gnures -- --nocapture
```

Native changes reuse existing traversals: actual copy-site classification
is cached in the COMMON replay, and archive COMMON history records local
visibility at input visits. Only global archive exclusions remain undated.
A local reference can reopen a COMMON already displaced by a DSO; a later
hidden weak definition cannot retroactively enable an earlier archive.
The queue exception applies only to a regular COMMON state, preserving
ordinary strong definitions.

All eight focused methods in the history/worklist packages pass, including
two public chronology controls. Fresh full-binary runtime validation is
recorded by the root agent after its joint rebuild.
