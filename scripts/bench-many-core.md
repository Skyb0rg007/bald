# WebAssembly and RISC-V many-core scorecards

`bench-many-core.py` runs the Wasm or RISC-V backend scorecard at every worker
width the host supports, reusing the backend harnesses. The fixed-width
[RISC-V](bench-riscv.md) and [Wasm](WASM-BENCHMARKS.md) scorecards cover
1/8/16-thread comparisons.

## Preparing a campaign

Prepare the Wasm manifest with `prepare-wasm-scorecard.py` or the RISC-V
corpus with `prepare-riscv-benchmarks.py`. RISC-V commands come from `--arms`
(format in [bench-riscv.md](bench-riscv.md)); Wasm commands are in the
manifest. Use immutable linker paths. If an extra arm keeps a release build
beside a PGO build, report both; do not pick whichever looks better.

## Running

Run on an otherwise idle Linux host with permission to read user and kernel
hardware counters and to set CPU frequency governors:

```sh
uv run --script scripts/bench-many-core.py --backend wasm \
  --manifest /path/to/wasm-manifest.json --readobj /usr/bin/llvm-readobj-18 \
  --directory /path/to/new-wasm-campaign

uv run --script scripts/bench-many-core.py --backend riscv \
  --manifest /path/to/riscv-inputs/manifest.json --arms /path/to/riscv-arms.json \
  --directory /path/to/new-riscv-campaign
```

`--directory` must be new; `--preflight-only` links everything without
timing; `--summarize` republishes a completed campaign. No other benchmark or
build may run concurrently. The runner sets the `performance` governor on the
allowed CPUs and restores the originals on exit.

## Width plan

The runner selects one logical CPU per physical core and measures 1, 4, 8,
16, 32 and the physical-core count on that one mask, so only the worker count
changes. SMT hosts add an all-logical-CPU configuration, and automatic mode
sees every allowed CPU with thread flags, `BALD_THREADS` and `RAYON_NUM_THREADS` removed. On
the 48-core / 96-thread EPYC host:

| Policy | Requested workers | Allowed CPUs |
|---|---|---|
| Matched physical-core scaling | 1, 4, 8, 16, 32, 48 | One hardware thread per physical core |
| Matched SMT scaling | 96 | All 96 logical CPUs |
| Automatic policy | No explicit request | All 96 logical CPUs |

Automatic results compare each linker's default policy, not equal worker
counts. Bald and Wild run with `--no-fork`. RISC-V linkers run on the host
with QEMU checking outputs outside timing.

## Measurement

A confirmed win requires the upper 95% Bald/competitor bound below one in both
passes (no practical margin or suite-wide adjustment). Unsupported outputs are
never wins. LTO kinds and physical, SMT and automatic configurations stay
separate; there is no aggregate across widths. Publishing requires complete
coverage, hardware counters running for at least 99% of their interval,
unchanged input and tool identities, and byte-identical Bald outputs across
widths and passes.

## Qualifying a source change

Add the previous Bald binary as a `before` arm with identical arguments. Both
backends then enforce the output-size guard and a 3% instruction-growth guard;
Wasm also requires byte-identical output against `before`. The `before`
comparisons appear in the report beside the external linkers.

The instruction guard uses total instructions (user plus kernel), because
filesystem allocation and copying are linker work too; never mix event sets
across arms, passes or widths. A failing width does not stop the grid; the run
exits non-zero, and a timing win in a failed scorecard does not mean the
guards passed. `summary.md` is the readable report; `summary.json` holds every
comparison.
