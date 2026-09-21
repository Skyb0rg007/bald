# RISC-V ELF performance scorecard

For complete host-wide scaling, use the [many-core runner](bench-many-core.md).
The command below preserves the original 1/8/16 comparison.

Prepare inputs separately from timing:

```sh
python3 scripts/prepare-riscv-benchmarks.py --directory /tmp/riscv-inputs
```

The fixed corpus has 18 workloads at 1, 8 and 16 requested threads. It covers
GP relaxation scaling, disabled-relaxation controls, C object and archive
links, section GC, debug output, glibc, and C++ with libstdc++ and exceptions.
The compiler and library inputs target RV64GC with the double-float ABI.
Linkers execute natively on the host; QEMU validates the produced RISC-V
programs outside timing. Native RISC-V host performance is a separate question.

The former `gp-pairs-4096` timing row is represented by the retained 512- and
16,384-pair endpoints. Both use the same indexed two-object relaxation path;
the intermediate row added no recorded loss or guard failure in the audited
campaigns. Disabled-relaxation controls and all three archive densities remain
required; intermediate archive extraction has caught regressions. See the
[overlap audit](benchmark-overlap-audit.md) for evidence and limits. Regenerate
old 19-case manifests; they are rejected rather than silently filtered. Historic
results retain their original population and must not be pooled with new
18-case aggregates.

Provide an `arms.json` with six explicit commands. Substitute real binary
paths; `before` is the previous Bald build used for regression checks:

```json
{
  "bald": ["/path/to/new/bald", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "before": ["/path/to/previous/bald", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "wild": ["/path/to/wild", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "reld": ["/path/to/reld", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "mold": ["/path/to/mold", "--no-fork", "-m", "elf64lriscv", "--threads={threads}"],
  "lld": ["/path/to/ld.lld", "-m", "elf64lriscv", "--threads={threads}"]
}
```

Validate the configuration before timing:

```sh
python3 scripts/bench-riscv.py --manifest /tmp/riscv-inputs/manifest.json \
  --arms arms.json --directory /tmp/riscv-preflight --preflight-only
```

Run the full campaign with exclusive use of 16 physical cores and the
performance governor. The following CPU numbers are for the repository's
EPYC benchmark host; select the corresponding physical cores on another host
and restore that host's original governor afterward:

```sh
cpupower -c 24-39 frequency-set -g performance
trap 'cpupower -c 24-39 frequency-set -g schedutil' EXIT
taskset -c 24-39 python3 scripts/bench-riscv.py \
  --manifest /tmp/riscv-inputs/manifest.json --arms arms.json \
  --directory /tmp/riscv-scorecard
```

Use new output directories for each run. Compilation, profiling, other tests
and compression must finish before timing starts. The host needs the RISC-V
GCC/G++ cross toolchain and libraries, qemu-user, strace, perf and GNU time.

The campaign uses 12 primary and 24 confirmation samples, balanced arm order,
fresh output files, warm inputs, and disabled Bald caches. Time is measured
at the existing direct-exec boundary. Instructions and GNU time peak RSS are
collected separately. A win requires the upper 95% paired-bootstrap ratio
bound below one in both passes. Unavailable or invalid comparator outputs
remain explicit records and never count as wins. The scorecard is for the
specified no-fork mode; it does not claim the default forked caller latency.

Bald must pass every runtime check, preserve the previous Bald output bytes,
and stay within the existing 3% instruction-growth limit in both passes.
Every successful arm is traced for resolved input provenance. Input and tool
identities are checked again after timing. `report.json` retains raw samples,
commands, failures, resource measurements and all paired confidence intervals.
