> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../ARTIFACTS.md).

# Supplemental archive diagnostics

Both supplemental workloads passed on exact frozen source
`15e53a1287db8943203a0333402ac1974db674c8` before the fresh full38 run.
They retain original inputs and use three alternating baseline/candidate
pairs, one thread, disabled cache, exact output bytes and strict less-than-1%
instruction growth. Their counters do not count toward full38 acceptance.

| Workload | Shape | Paired median change |
| --- | --- | ---: |
| Long names | 64 archive members ×64 strong definitions, exactly128-byte names | -2.884218% |
| Actual C++ | 64 archive members ×64 weak functions/COMDAT groups,176–179-byte mangled names | -0.016061% |

The `prepare.py` copies preserve both original generators. The15e53 input
receipts contain all131 hashes per workload, exact argv/environment and the
complete qualified production manifest. Earlier11d44 receipts and the C++
linear-equality proof preserve their premeasurement provenance. The generic
runner executes from each prepared fixture directory. Full diagnostic
reports are in the parent directory as `diagnostic-*-15e53.json`.
