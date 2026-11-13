> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Round 15 optimized ELF performance check

Compared exact pre-task main `3dee9e1b84` with the source through
`140f72ec5a`. Both are standalone `bald-elf` binaries built from the same
scratch worktree paths with Rust 1.99.0 using:

```sh
cargo build --locked -p bald-elf --no-default-features --profile ci-test
```

This uses optimized release semantics without ThinLTO. It measures native
ELF input linking; LLVM LTO input support is disabled in both arms.
It is not a production release or full application-corpus qualification.

`generate.py` creates 257 x86-64 objects with 32,768 named functions, merge
strings, writable data and an extra section. `measure.py` compares an ordinary
static full link and a GNU INSERT link with an inner ALIGN that causes reflow.
Every generated output executes and must exit 42. The cache is disabled,
`RAYON_NUM_THREADS=1`, and the harness is pinned to CPU 0. No compilers or
other root task builds were active during measurement. Forty pairs per
workload use a seeded balanced AB/BA order. Timings include process startup
and link completion, excluding execution of the resulting program.

| Link | Baseline median ms | Patched median ms | Median paired B/A | Paired bootstrap 95% interval |
|---|---:|---:|---:|---:|
| Full | 18.721 | 19.158 | 1.009 | 0.989–1.041 |
| INSERT reflow | 21.021 | 20.625 | 0.972 | 0.957–1.010 |

These samples do not establish a timing difference; the full-link interval
also permits a small slowdown. They provide no evidence of a material
regression on this corpus, and do not establish performance on other targets,
thread counts, incremental workloads, or production ThinLTO builds. Independent
executable-copy blocks were not measured. Raw samples and balanced orders are
in `results.json`, and console output is in `measurement.log`.

To reproduce, generate the corpus beside `generate.py`, put the two binaries
beside `measure.py` as `baseline-ld` and `patched-ld`, then run:

```sh
python3 generate.py
taskset -c 0 python3 measure.py
```

`baseline-sh4-tls.log` and `baseline-bounds.log` also establish the two
neighboring structural failures against exact pre-task main: the SH-4 TLS
relocation-list assertion and the GNU `AFTER .data1` `_edata` offset assertion.
The latter is repaired by `140f72ec5a`; the former remains a preexisting test
failure. Both baselines were run with the provisioned tools, not skipped.
