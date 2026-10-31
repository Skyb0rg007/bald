# F1708–F1715 validation

The production release binary at cdedb243f8 passes
`python3 scripts/test-correctness-f1708-f1715.py CANDIDATE`.
The matrix checks LLD legacy GC roots and GNU filtering, signed constructor
priorities and last-dot suffixes, AArch64/i386 canonical IFUNC metadata,
call-only AArch64 IFUNCs, i386 PIE IFUNC references, imported absolute TLS-IE
relocations, base version names, undefined bindings, and GNU TLS rewrites
including an instruction that must retain its GOT slot.

The cached GC classifier records a personality-independent superset of roots;
the marking phase then applies GNU or LLD rules. Both stages are tested.
Priority keys remain four bytes. Numeric suffixes use the direct suffix path;
nested or malformed suffixes use the last-dot fallback. Legacy lists reverse
LLD's signed priority order, with inversion only for a dot immediately after
`.ctors` or `.dtors`, following
[LLD 23 OutputSections.cpp](https://github.com/llvm/llvm-project/blob/release/23.x/lld/ELF/OutputSections.cpp).

## Integration checks

After merging upstream through 34955638d3, the development binary also passes
the full regression script. The i386 PIE case checks both a RELATIVE data word
containing the canonical stub address and the resolver's IRELATIVE slot.

The targeted Cargo test run passes 35 tests across bald-layout-bin-names,
bald-section-class, bald-reloc-scan, bald-layout-assign-values,
bald-elf-link-options, bald-output-apply-i386, and bald-reloc-scan-i386.
Crate-size, path-attribute, wildcard-import, and whitespace checks pass.

## Performance

Controls compare upstream b3fc337f37 with cdedb243f8, before integrating later
upstream changes. Both use the production release profile: ThinLTO and one
codegen unit. Caching is disabled, one worker is used, and each result is the
median of three Callgrind instruction counts. Outputs must match byte for byte.

Run `python3 scripts/bench-correctness-f1708-f1715.py BASELINE CANDIDATE`
with Valgrind on PATH, or set VALGRIND to its executable.

| Control | Baseline instructions | Candidate instructions | Change |
| --- | ---: | ---: | ---: |
| ordinary | 1,687,996 | 1,688,596 | +0.0355% |
| 4,096 init priorities | 16,386,707 | 16,403,138 | +0.1003% |
| i386 initial-exec TLS | 1,711,316 | 1,711,662 | +0.0202% |

All controls remain within 0.101%; outputs match byte for byte. The direct
suffix path reduced the constructor-heavy difference from +0.75% to +0.10%.
