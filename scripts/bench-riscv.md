# RISC-V ELF performance scorecard

`bench-riscv.py` compares linkers on 18 RISC-V workloads at 1, 8, and 16
requested threads. For full host-width scaling, use the
[many-core runner](bench-many-core.md), which accepts the same `arms.json`.

## Corpus

Prepare inputs separately from timing:

```sh
python3 scripts/prepare-riscv-benchmarks.py --directory /tmp/riscv-inputs
```

The workloads cover GP relaxation at 512 and 16,384 pairs, disabled-relaxation
controls (`--no-relax`, `--no-relax-gp`), C object links, archives at three
extraction densities, section GC, debug output, glibc, and C++ with libstdc++
and exceptions. Inputs target RV64GC with the double-float ABI. The runner
rejects any other population, including old 19-case manifests; regenerate
them. Do not pool 19-case results with 18-case aggregates. The
[overlap audit](benchmark-overlap-audit.md) records why each row is kept.

The host needs the RISC-V GCC/G++ cross toolchain and libraries, qemu-user,
strace, perf, and GNU time.

## Arms

`arms.json` maps arm names to explicit commands with a `{threads}`
placeholder. `bald`, `wild`, `reld`, `mold`, and `lld` are required; `before`
is the previous Bald build for regression checks. Reld must use
`--engine=reld` (the many-core runner enforces it):

```json
{
  "bald": ["/path/to/new/bald", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "before": ["/path/to/previous/bald", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "wild": ["/path/to/wild", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "reld": ["/path/to/reld", "--engine=reld", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "mold": ["/path/to/mold", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "lld": ["/path/to/ld.lld", "-m", "elf64lriscv", "--threads={threads}"]
}
```

## Running

Validate the configuration first:

```sh
python3 scripts/bench-riscv.py --manifest /tmp/riscv-inputs/manifest.json \
  --arms arms.json --directory /tmp/riscv-preflight --preflight-only
```

A full campaign must run on exactly 16 allowed CPUs, all using the
`performance` governor. On the EPYC benchmark host (substitute 16 physical
cores and the original governor elsewhere):

```sh
cpupower -c 24-39 frequency-set -g performance
trap 'cpupower -c 24-39 frequency-set -g schedutil' EXIT
taskset -c 24-39 python3 scripts/bench-riscv.py \
  --manifest /tmp/riscv-inputs/manifest.json --arms arms.json \
  --directory /tmp/riscv-scorecard
```

- `--directory` must be new.
- `--threads N ...` runs an explicit scaling diagnostic instead (`0` means
  automatic).
- `--samples` and `--confirmation-samples` default to 12 and 24.

Finish compilation, profiling, other tests, and compression before timing.

## Measurement and acceptance

The campaign uses balanced arm order, fresh output files, warm inputs, and
disabled Bald caches. Time is measured at the direct-exec boundary;
instructions and GNU time peak RSS are collected in separate runs. Linkers run
on the host and QEMU validates the RISC-V outputs outside timing, so results
say nothing about linking on RISC-V hardware. The scorecard measures no-fork
mode, not forked caller latency.

A win requires the upper 95% paired-bootstrap ratio bound below one in both
passes. Unavailable or invalid comparator outputs stay in the report and never
count as wins. Bald must pass every runtime check, match the `before` output
bytes, and stay within 3% instruction growth in both passes.

Every successful arm is traced for resolved-input provenance, and input and
tool identities are rechecked after timing. `report.json` keeps raw samples,
commands, failures, resource measurements, and all paired confidence
intervals.
