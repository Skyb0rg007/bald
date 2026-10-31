# F1782–F1788 verification

GNU i386 import members distinguish fixup-bound exports from explicit DEF
renames, keep undecorated aliases distinct, and retain fixup-bound decoration
under `--kill-at`. The GNU emulation symbol `__dll__` follows `--dll` independently
of whether the image is shared.

GNU discarded RISC-V ULEB relocations preserve the assembled bytes. Discarded
x86-64 fields use GNU's plain clearing value; LLD preserves ordinary expressions
for non-absolute relocations. GDB legacy ranges recognize the configured marker
without interpreting a linker-written dead pair as a live base selection. Both
index cache layers include the configured marker in their keys.

Regression commands (after building `target/debug/bald`):

```sh
python scripts/test-correctness-f1782-f1785.py target/debug/bald
python scripts/test-correctness-f1786-f1788.py target/debug/bald
python scripts/test-correctness-f1443-f1451.py target/debug/bald Backlog.test_F1448_fixup_exports_offer_decorated_imports
cargo test -p bald-pe-implib -p bald-pe-implib-names -p bald-pe-write-exports -p bald-output-gdb-units -p bald-output-apply -p bald-elf-post -p bald-output-apply-riscv64 -p bald-output-apply-util -p bald-output-apply-routing
```

Generated GNU i386 import objects also carry SafeSEH compatibility metadata, so
MSVC-style consumers can use the resulting import library with `/safeseh`.

## Targeted performance check

The benchmark compares matching development-profile snapshots of the starting
main (`b3fc337f37`) and the fixes, before integrating concurrent main changes.
It uses 500,000 entries, one linker thread, disabled parse caches, CPU affinity,
24 interleaved trials and four warmups. Debug information was stripped from
both executable copies. These measurements are diagnostic development-build
checks, not optimized-release throughput measurements. The shared machine
showed substantial timing variance; raw samples are retained in
[`performance.json`](../scripts/results/correctness-f1782-f1788/performance.json).

| Fixture | Baseline median | Candidate median | Ratio |
|---|---:|---:|---:|
| Live x86-64 absolute references | 186.1 ms | 188.5 ms | 1.013 |
| Discarded x86-64 PC32/PC64 fields | 395.8 ms | 265.8 ms | 0.671 |
| Live RISC-V absolute references | 312.1 ms | 313.6 ms | 1.005 |

Reproduce with matching-profile executables:

```sh
python scripts/bench-correctness-f1782-f1788.py BASELINE CANDIDATE --cpu CPU
```

The RISC-V check runs inside the existing ULEB handler. The GNU x86-64 clearing
helper runs only on discarded targets. Neither adds input-wide work to live
relocation processing.

The neighboring PE precedence and directive/import-library tests also pass.
The broader neighboring GNU/ARM runtime suite could not complete because this
environment lacks the MinGW reference linkers and `qemu-arm`.
