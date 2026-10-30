# F1600–F1603 correctness repairs

Baseline: main at `0e01f2b1f954fc31cade71b6bdda0fd21551dc5a`.
The isolated candidate is `a9a2aaded1`, before merging concurrent main updates.
Both binaries use Rust 1.99.0, the release profile with ThinLTO, and the
same provisioned LLVM 22 SDK.

- F1600: built-in note grouping respects write/execute permission boundaries
  and explicit section placements before addresses are assigned. Script note
  contiguity retains its existing policy.
- F1601: GNU bare aliases retain metadata even for untyped targets, allowing
  ELFv1 calls to follow the target's function descriptor.
- F1602: GNU RISC-V executables export the linker-defined gp anchor before
  the library-only export boundary. GP relaxation remains enabled.
- F1603: LLD expression operands supplied by DSOs receive regular demand before
  undefined-symbol classification. This covers aliases and active script reads;
  static links skip the new DSO-demand work. Expression provenance is distinct
  from forced roots (`-u`) and preserves the 64-byte global-symbol record.

## Verification

Run `python3 scripts/test-f1600-1603.py target/release/bald` with clang,
objcopy, readelf and llvm-objdump on PATH. The unchanged baseline fails all
four groups. The tests check NOTE containment at both page-size options,
explicit note placement, ELFv1 branch destinations for assignment and PROVIDE,
the gp dynamic export and retained gp relaxation, and native execution through
bare aliases, arithmetic expressions and script assignments. A plain weak
reference remains insufficient to retain an as-needed library. The F1603
fixtures also pass with LLD 23.1.1 (omitting Bald's `--no-fork` option).

PPC64 and RISC-V checks inspect output instructions and ELF metadata;
cross-architecture runtime emulators are not installed in this environment.

The neighboring release suites passed: `elf_phdr_order` (2), `ppc64_edges` (5),
and `riscv_link_compat` (7). Crate-size, path-attribute, wildcard-import,
formatting and whitespace checks passed.

## Performance

Twenty measured alternating pairs follow four warmup pairs per workload and
thread count, with `BALD_CACHE=off`, `--no-fork`, fresh outputs and no concurrent
compilation. Every output matches the baseline byte for byte; the executable
fixtures also return their expected statuses. Times include process startup.

| Workload | Threads | Baseline median (ms) | Candidate median (ms) |
| --- | ---: | ---: | ---: |
| chain201 | 1 | 8.134 | 7.086 |
| sections12288 | 1 | 15.027 | 13.912 |
| dso400 | 1 | 9.901 | 9.207 |
| chain201 | 4 | 8.770 | 7.811 |
| sections12288 | 4 | 18.017 | 15.409 |
| dso400 | 4 | 19.707 | 14.295 |

No slowdown was observed in these cases. These are local timing observations,
not a claim of a general speedup. The workloads contain 201 objects, 12,288
custom sections, and 401 objects in a shared library respectively. The fixes
leave relocation hot loops unchanged and retain GNU gp relaxation.

[Raw samples, regression results and benchmark command](../scripts/results/correctness-f1600-f1603-2026-10-30/)
preserve the local validation record. The benchmark script expects this cloud
fixture tree and the unchanged baseline binary at `/tmp/bald-main-baseline`.

## Forced-root integration follow-up

Concurrent main changes introduced a filter that deliberately excludes pure
forced roots from as-needed demand. The first integration run caught F1603
regressing through that filter. `e766c3a87f` adds distinct expression provenance,
including when `-u` also names the operand. It preserves the 64-byte global
record and carries expression demand through weak-copy and diagnostic handling.
The regression now executes all three expression forms both with and without
`-u`, and checks that static RISC-V output stays static.

All four regression groups and the 14 neighboring release tests passed for
`e766c3a87f`. A second matched comparison uses the integrated `1f8041c7eb` binary
as baseline and the same benchmark procedure:

| Workload | Threads | Baseline median (ms) | Candidate median (ms) |
| --- | ---: | ---: | ---: |
| chain201 | 1 | 4.982 | 4.195 |
| sections12288 | 1 | 10.675 | 10.241 |
| dso400 | 1 | 6.928 | 6.300 |
| chain201 | 4 | 4.826 | 4.451 |
| sections12288 | 4 | 9.382 | 9.191 |
| dso400 | 4 | 5.813 | 5.048 |

All outputs again match byte for byte, with no observed slowdown. The
`provenance-*` artifacts retain this second comparison and its regression log.
After merging further concurrent updates at `64cb1ad681`, the affected
`bald-layout-dyn-select`, `bald-layout-dyn-scan` and
`bald-layout-assign-sections` crates also built successfully in release mode.
That merge preserves GNU forced-file selection and the distinct LLD expression
arm. The full-binary runtime and timing results above identify the tested source
revision explicitly; they precede this last merge.
