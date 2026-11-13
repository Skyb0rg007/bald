> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# PPC64 RELRO claim verification

The fresh `bb60f0066a` executable and the preserved `4864b8ef41` baseline
already pass the claimed INSERTRUN3-02/-07 writable-section regressions.
No PPC64 production edit was needed.

The existing -02 and -07 methods pass without tool skips; -07 includes its
RISC-V glibc runtime half. Their baseline logs are included. Root's combined
fresh audit run independently reruns those integration methods.

## Expanded structural verification

The matrix uses GNU ld 2.44, LLVM 19.1.7, and frozen bald executables with
cache disabled. It checks ELFv2 little/big endian and ELFv1 big endian;
static, non-PIE, PIE and shared outputs; lazy/eager binding; BEFORE/AFTER
`.plt` and `.tocbss`; aligned BEFORE `.data` and AFTER `.toc`; and actual
`.tocbss`, `.tdata` and `.tbss` inputs. The loader-visible RELRO page ranges
are checked for both 4 KiB and 64 KiB pages.

Of 144 cases, GNU leaves `.w` writable in 120. Both bald snapshots preserve
all 120. The baseline comparison made 288 links; the fresh three-provider
comparison made 432 links. Every required tool ran.

The 24 eager `.plt` BEFORE/AFTER contrasts are excluded from writable-program
correctness claims: GNU protects `.w` there, while both bald snapshots keep
it writable. Writing those bytes is invalid under the reference. This packet
does not claim complete GNU/bald segment-layout equality.

## Runtime verification

A small program performs a real store into `.w` after its dynamic loader
applies RELRO, then exits 13. The prior baseline packet has 20 valid dynamic
writer cases each for little-endian ELFv2 and big-endian ELFv1, using GNU and
bald: 80 successful QEMU executions. The fresh packet reruns only the 20 valid
little-endian cases using GNU and fresh bald: 40 successful executions.
No runtime case was skipped. The eager `.plt` reference-protected cases are
outside the valid-writer set.

An initial hand-written ELFv1 fixture used a code entry address where the
ABI requires a function descriptor, so GNU's own executable segfaulted.
The fixture was corrected to provide `_start` in `.opd`, after which both
GNU and bald passed. That initial harness error is not a linker bug or
negative candidate evidence; the recorded final script includes the fix.

## Reproduction

The scripts create their fixture files under `BALD_PPC_WORK` (default
`/workspace/scratch/round17-ppc`). Run the structural script before the
runtime script. Set the two bald paths to the snapshots being compared.
The extracted cross GNU linkers are under `.bald-tools/cross/usr/bin`.

```sh
source /workspace/.bald-tools/round16-env.sh
export BALD_PPC_BASELINE=/workspace/scratch/round17-baseline-4864
export BALD_PPC_LATEST=/dev/shm/round17-baseline-bb60
BALD_PPC_SOURCE=bb60f0066a python3 verify.py
BALD_PPC_RUNTIME_ABIS=le-v2 BALD_PPC_RUNTIME_SIDES=gnu,latest python3 runtime.py
```

GNU references came from Debian trixie packages
`binutils-powerpc64-linux-gnu` and `binutils-powerpc64le-linux-gnu`, version
`2.44-3`, downloaded with the existing task-local APT configuration and
extracted without a system install. `identities.json` records binary hashes.
