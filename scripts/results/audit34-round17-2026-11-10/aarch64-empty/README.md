> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Empty-section address and AArch64 GOT verification

Both new `audit35_a64` regressions reproduce on exact optimized main
`bb60f0066a`. A far label in an empty allocated output section is omitted
from the reach proof; a GNU empty orphan loses its explicit CLI address.

The repaired section-bounds fold includes empty allocated marker addresses.
The existing GNU CLI padding loop records the requested VMA for an empty
non-unique input and retains the existing input-alignment padding path.
Aligned empty markers consume no bytes; misaligned requests get the same
padding as GNU. No input/symbol traversal or common-path allocation was added;
ordinary low-address AArch64 images retain the local-only shortcut.

The two actual regression tests pass without skips on the optimized partial
checkpoint. They include both personalities, full-script/CLI 8 GiB markers,
and GNU allocated/nonallocated 512 MiB markers with symbol and `.quad` checks,
including 4 KiB-aligned inputs at a misaligned requested address.

`verify.py` compares GNU ld 2.44, genuine LLD 23.1.1 and both Bald personalities.
All 24 repaired comparisons pass; all eight AArch64 outputs run with exit 0.
The nonallocated CLI marker deliberately differs by personality: GNU honors
its address, while LLD keeps zero. Baseline failures and fixed results are
retained in `before.json` and `after.json`; exact code/binary hashes are in
`identity.json`. This is correctness proof, not performance data.

Reproduce with the private cross-tool environment or equivalent tools:

```sh
source /workspace/.bald-tools/round17-env.sh
python3 verify.py --bald /path/to/bald --reference-lld /path/to/ld.lld --expect-fixed
```

The LLD argument must retain its `ld.lld` invocation name when it points to
a multicall `rust-lld` binary. The script checks the reported version.
