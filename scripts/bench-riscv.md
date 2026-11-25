# RISC-V ELF performance scorecard

`bench-riscv.py` compares linkers on 18 RISC-V workloads at 1, 8, and 16
requested threads. For full host-width scaling, use the
[many-core runner](bench-many-core.md), which accepts the same `arms.json`.

## Corpus

Prepare inputs separately from timing:

```sh
uv run --script scripts/prepare-riscv-benchmarks.py --directory /tmp/riscv-inputs
```

Inputs target RV64GC with the double-float ABI. The runner rejects old
19-case manifests; do not pool them with 18-case results. The
[overlap audit](benchmark-overlap-audit.md) records why each row is kept.

The host needs the RISC-V GCC/G++ cross toolchain and libraries, qemu-user,
strace, perf, and GNU time.

## Arms

`arms.json` maps arm names to explicit commands with a `{threads}`
placeholder. `bald`, `wild`, `mold`, and `lld` are required; `before`
is the previous Bald build for regression checks:

```json
{
  "bald": ["/path/to/new/bald", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "before": ["/path/to/previous/bald", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "wild": ["/path/to/wild", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "mold": ["/path/to/mold", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "lld": ["/path/to/ld.lld", "-m", "elf64lriscv", "--threads={threads}"]
}
```

## Running

Validate the configuration first:

```sh
uv run --script scripts/bench-riscv.py --manifest /tmp/riscv-inputs/manifest.json \
  --arms arms.json --directory /tmp/riscv-preflight --preflight-only
```

A full campaign must run on exactly 16 allowed CPUs, all using the
`performance` governor. On the EPYC benchmark host (substitute 16 physical
cores and the original governor elsewhere):

```sh
cpupower -c 24-39 frequency-set -g performance
trap 'cpupower -c 24-39 frequency-set -g schedutil' EXIT
taskset -c 24-39 uv run --script scripts/bench-riscv.py \
  --manifest /tmp/riscv-inputs/manifest.json --arms arms.json \
  --directory /tmp/riscv-scorecard
```

`--directory` must be new. Finish compilation, profiling and other tests
before timing.

## Acceptance

Linkers run on the host and QEMU validates outputs outside timing, so results
say nothing about linking on RISC-V hardware, and no-fork mode is measured.
Wins need the 95% upper bound below one in both passes (no practical margin or
suite-wide adjustment). Bald must pass every runtime check, match the `before`
output bytes, and stay within 3% instruction growth in both passes.
