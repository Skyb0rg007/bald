# Performance qualification for the recent100 repairs

All **38 controls passed** on exact source `f1e5940d4b5d572d163befd2e202aa6652508e9d`.
The largest paired median instruction increase is **+0.834612%**
(`elf-excluded-archive512`), below the unchanged strict 1% budget. Three alternating
pairs (AB, BA, AB) produced **228 instrumented links**. All 230 frozen input
hashes were retained. **33 controls produce identical bytes** across all six
outputs; five intentional metadata/layout differences pass declared independent
oracles. All four GNU CFI controls again require exact bytes.

Baseline source: `37a1fd8053c9a6f6ee604e9ec93483e5eebc88a5`.
Baseline binary SHA-256: `fe99a54f923554f4a85df2e4a36d66fa8eb08301663a296cf69816fd8966c245`.
Candidate binary SHA-256: `5ab72aca72452b2f8e65d5a58668da00f4b56d7fb9b3864723adc0dd0d2a411b`.
Production manifest: `5197d3a818fdcd9cf007260e501a5faf3e1635072acd8b4f6d61b890db4dae03`.
The complete **162-path changed production set**, including untracked paths,
and every captured digest matched qualified Git/main/scratch before and after
measurements. Copied-receipt negative checks reject omitted and unexpected
receipt paths before any baseline/candidate links. Qualified source stayed
unchanged throughout this fresh run.

Both binaries use Rust1.99.0, default features, optimized `ci-test`, debug0,
16 codegen units, LTO off, incremental compilation disabled and four build
jobs. Measured links use one thread, `--no-fork`, and disabled caches except
three explicit warm controls. Null reuse and genuine ICF proof reuse are
checked separately; the latter and the cached unique-section control delete
the output before every link. All cache proofs run outside instrumentation.
The separate cross-version proof passes baseline null reuse, candidate
unforced rebuild with correct GNU metadata, then candidate null reuse.
Executable identity and namespace guards can both reject stale proofs; this
does not isolate the namespace salt effect.

The original28 controls and ten additions retain their workloads, pairs and
budgets. Before comparative measurements, declared oracles cover corrected
synthetic-symbol attributes, excluded-archive visibility, dead TLS GOT removal
and Mach-O section order. Metadata controls preserve every other symbol and
nonmetadata section byte/geometry. Mach-O controls retain user section data,
normalized pointers and defined symbols while requiring LLD23 section order.
The TLS control requires LLD23 relaxed text, no GOT, exact TLS templates,
symbol offsets and PT_TLS extent/alignment. Four inherited GNU2.44 geometry
oracles retain allocated section names/types/flags/VMAs/sizes/alignment and
named user values. Their declared limits remain in the premeasurement plan.

| Control | Paired median instruction change | Correctness |
| --- | ---: | --- |
| `elf-cfi-partial-nonzero` | +0.375137% | Identical bytes |
| `elf-symbols4000` | +0.352893% | Identical bytes |
| `geometry-ordering-fragment` | +0.385641% | Identical bytes + GNU geometry oracle |
| `elf-relr4000` | +0.095277% | Reference symbol attributes + unchanged other semantics |
| `elf-cfi-gnu` | +0.662001% | Identical bytes |
| `elf-cfi-gc-gnu` | +0.680271% | Identical bytes |
| `elf-cfi-lld` | +0.614868% | Identical bytes |
| `pe-coff-symtab1024` | +0.187231% | Identical bytes |
| `elf-small` | +0.356359% | Identical bytes |
| `elf-common64` | +0.278736% | Identical bytes |
| `elf-common32` | +0.503352% | Identical bytes |
| `elf-null-relink` | +0.362045% | Identical bytes |
| `elf-icf-proof-reuse` | +0.290147% | Identical bytes |
| `elf-script128` | -2.910379% | Identical bytes |
| `elf-nocross4000` | +0.197732% | Identical bytes |
| `elf32-gotoff4000` | -17.448159% | Identical bytes + declared reference oracle |
| `elf-aarch64-tls1024` | -1.064051% | LLD relaxed TLS / no-GOT oracle |
| `pe-functions256` | +0.114140% | Identical bytes |
| `pe-cfg256` | +0.094616% | Identical bytes |
| `pe-commons512` | +0.131081% | Identical bytes |
| `pe-arm64-short4000` | +0.339635% | Identical bytes |
| `macho-got2000` | +0.054027% | Identical bytes |
| `macho-objc-x64` | +0.461938% | LLD section order + unchanged normalized user data |
| `macho-objc-arm64` | +0.129891% | LLD section order + unchanged normalized user data |
| `elf-native-archive4096` | +0.714673% | Identical bytes |
| `geometry-empty-positional` | +0.353335% | Identical bytes + GNU geometry oracle |
| `geometry-duplicate-text` | +0.345573% | Identical bytes + GNU geometry oracle |
| `geometry-removed-address` | +0.313194% | Identical bytes + GNU geometry oracle |
| `elf-aarch64-adrp2048` | +0.770452% | Identical bytes |
| `elf-arm32-calls2048` | +0.168185% | Identical bytes |
| `elf-riscv-jal2048` | +0.554179% | Identical bytes |
| `elf-ppc64-calls2048` | +0.166370% | Identical bytes |
| `elf-script2048` | -32.292209% | Identical bytes |
| `elf-unique2048-cached` | -40.849193% | Identical bytes |
| `elf-excluded-archive512` | +0.834612% | Reference symbol attributes + unchanged other semantics |
| `elf-dso512-object-first` | +0.216547% | Identical bytes + declared reference oracle |
| `elf-dso512-library-first` | +0.797338% | Identical bytes + declared reference oracle |
| `elf-i386-shared-ie1024` | +0.666262% | Identical bytes + declared reference oracle |

The rejected7ae72 checkpoint and both harness segments remain archived.
Its four instruction overages were repaired in source, and empty `STT_FILE`
serialization was restored. No failing workload was removed or weakened.
A proof-only file/directory API error was corrected before this fresh run;
all38 final controls were rerun with one harness and no retained counters.

[Raw counters](performance.json), [build receipt](candidate-build-receipt.json),
[baseline receipt](baseline-build-receipt.json), [premeasurement plan](performance-plan.json),
[cache upgrade proof](cross-version-cache-proof.json), and
[functional evidence](validation.md) retain exact boundaries. These are targeted
instruction controls; full scorecard, shipping ThinLTO and hardware elapsed-time
parity are outside this qualification. Later unrelated upstream changes are
outside the frozen f1e5940d source snapshot. No CI was dispatched.
