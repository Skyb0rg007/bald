# ELF workload routing

Bald sizes its ELF worker pools from cheap workload facts. This directory is
the operational reference for the production policy, opt-in workload records,
and validation tools.

The former dated plans and results were preregistered experiment records, not
runtime documentation. Their complete pre-compaction snapshot remains in Git
at commit `99a6a7b7`:

```sh
git ls-tree -r --name-only 99a6a7b7 routing/
git show 99a6a7b7:routing/PILOT-2026-08-08.md
git log --all --full-history -- routing/
```

## Production policy

Explicit `--threads=N` or `--no-threads` settings take precedence, followed by
`RAYON_NUM_THREADS`. They retain single-pool semantics and suppress automatic
routing. Worker counts below are capped by available capacity.

With no override, Bald first establishes a host width. Small hosts use all
logical CPUs. Larger uniform hosts start from physical cores; proven hybrid
hosts use performance cores. Workloads with enough sustained parallel work may
use a bounded SMT reserve, capped at 24 workers.

The pre-expansion route applies these decisions in order:

```text
inputs >= 512 and estimated bytes/input >= 4 KiB
                                                     => single 16
300 <= inputs < 500 and estimated bytes >= 24 MiB
                                                     => single 12
300 <= inputs < 500                                 => bootstrap 8, post 8
estimated bytes >= 24 MiB and inputs >= 16          => bootstrap 8, post 12
otherwise                                           => single-pool fallback
```

The estimate reads at most 64 direct-input metadata records and stops early
once the byte class is decided. An unresolved library is conservatively priced
at 2 MiB. When the normal decision table declines and the first 32 inputs
average at least 32 KiB, the archive-rescue estimate also prices the last 32
inputs. A combined endpoint volume of at least 24 MiB selects the existing
`8 -> 12` route; this adds no probes to explicit-width links.

The single-pool fallback uses these measured corrections around its baseline
of one worker per 16 inputs, floored at four and capped by the host width:

```text
exactly 2 direct files and estimate < 4 MiB           => 2 workers
small compiler-driver dynamic link                   => 4 workers
estimated bytes >= 8 MiB                             => full host width
inputs < 300 and estimate < 4 MiB                    => 4 workers
inputs >= 512 and estimated bytes/input < 4 KiB      => cap at 8 workers
otherwise                                            => count-based baseline
```

### Refinement after archive expansion

Expansion can reveal far more object work than the command line suggests.
Bald has three bounded refinements, both disabled by explicit thread controls:

- A `8 -> 8` moderate route replaces the precreated eight-worker pool with a
  fresh 16-worker pool when expansion finds at least 1,024 units and either
  at least 336 command inputs plus 64 MiB of object bytes, or 256 MiB of object
  bytes regardless of command count.
- An `8 -> 12` route replaces the precreated twelve-worker pool with a fresh
  16-worker pool only when expansion finds at least 1,024 units and 1 GiB of
  object bytes. The pre-expansion estimate stops at 24 MiB, so this decision
  deliberately uses the expanded volume. The article's Godot workload improves;
  the sub-GiB Clang workload retains twelve workers. See the
  [measurements](../scripts/results/article-improvements-2026-09-20/README.md).
- A single pool no wider than four is replaced with a fresh 16-worker pool
  when the command has at least 96 inputs and expansion finds at least 512
  units and 64 MiB of object bytes.

These decisions use counts and byte totals already produced by expansion.
They do not add another input scan. Workload records identify the discarded
pool as `intermediate_workers` and set `refinement_phase` to `"expanded"`.

The source of truth for exact constants and precedence is
`crates/bald-pool-policy/src/lib.rs`; its boundary tests cover every branch.

## Decision summary

The experiment history led to a deliberately small production policy:

| Question | Decision |
|---|---|
| One global worker count | Rejected; input count, byte volume, density, and host capacity matter. |
| Automatic two-stage `8 -> 8` / `8 -> 12` pools | Shipped for measured pre-expansion bands. |
| Exact-two small direct-object leaf | Shipped at two workers. |
| Moderate byte-large links | Shipped as one 12-worker pool. |
| Dense high-fan-in links | Shipped as one 16-worker pool. |
| Ultra-tiny high-count links | Shipped with an eight-worker ceiling. |
| Lower or blanket single-eight leaves | Rejected or left unchanged when independent populations failed or lacked coverage. |
| Late relocation-count and retained-pool routes | Rejected on frozen overhead gates. |
| Archive-expanded byte/unit refinement | Shipped only for the bounded shapes described above. |
| Tiny-member per-archive two-lane implementation | Rejected; phase wins did not survive end to end. |

The broad regression corpus contains 144 final links from 133 projects across
15 capture populations: 135 non-LTO and nine full-LTO links. New routing work
must split training and validation by repository, freeze its decision and
acceptance gate before opening holdout timing, and validate every output.

## Recording workload shapes

Set `BALD_ROUTE_DIR` to write one current-contract JSON record for each successful
full ELF link. Recording is off when the variable is absent or empty and is
not required by automatic routing. Records omit paths, command lines, symbol
names, section names, host names, and file contents. The optional
`BALD_ROUTE_WORKLOAD_ID` is the only free-form identifier.

The current contract is [`schema.md`](schema.md).

For a direct linker invocation, sweep worker widths in interleaved order and
execute every output:

```sh
uv run --script scripts/route-sweep.py \
  --record-dir /home/user/reference/bald-routing/records \
  --output-root /dev/shm \
  --threads default,1,2,4,8,12,16 --runs 11 \
  -- /absolute/path/to/bald @/absolute/path/to/link.rsp
```

Use `--verify-arg` for program arguments and `--verify-argv0` for multicall
binaries. For a compiler-driver link, add `--compiler-driver`; do not include
source files, because compilation would then contaminate the experiment and
could replace inputs between arms.

Use `--verify exists` only for an artifact that cannot run directly, such as a
shared library, and provide an independent load or structural check around the
sweep. The harness disables Bald's caches and fork path, uses fresh outputs,
requires byte-identical results across widths, and ranks Bald's internal phase
timings rather than compiler-driver wall time.

## Auditing the production decision

Use `scripts/route-production-sweep.py` to compare automatic routing with
explicit single-pool controls:

```sh
uv run --script scripts/route-production-sweep.py \
  --record-dir /home/user/reference/bald-routing/audit \
  --single-workers 8,12,16 \
  --paired-single 8 \
  --runs 21 \
  -- /absolute/path/to/bald @/absolute/path/to/link.rsp
```

`--paired-single` is the predeclared primary control and must also occur in
`--single-workers`. Automatic and that control run adjacently in balanced
order; the median of their per-round ratios is the primary regression
statistic. Other widths remain shuffled exploratory oracle probes.

Freeze the workload, paired control, seeds, and acceptance rule before using
oracle columns to judge a production change. A favorable point estimate alone
is not a policy result.

## Packing and analysis

Per-invocation files are atomic but inefficient for durable storage. Validate
and pack a completed batch with:

```sh
uv run --script scripts/route-pack.py \
  /home/user/reference/bald-routing/records \
  /home/user/reference/bald-routing/batch-001.jsonl.gz
```

The packer refuses to overwrite an artifact. `--remove-source` removes the
validated input records only after the compressed batch is complete.

Analyze one or more workload sessions with:

```sh
uv run --script scripts/route-analyze.py \
  --json /home/user/reference/bald-routing/analysis.json \
  /home/user/reference/bald-routing/zlib.jsonl.gz \
  /home/user/reference/bald-routing/lua.jsonl.gz
```

Each positional input is one workload. The report gives workloads equal
weight rather than letting a build with hundreds of similar links dominate.

## Data and validation policy

- Keep checkouts, compiler outputs, response files, raw records, and packed
  datasets outside Git. `/.bald-routing/` is ignored for local scratch work.
- Track only small manifests: upstream identity, immutable revision, license,
  toolchain, build recipe, verifier, artifact size, and SHA-256.
- Run `uv run --script scripts/check-git-size.py` before committing; it rejects
  tracked or non-ignored files above 10 MiB.
- Treat a link invocation as one observation, but split training and holdout at
  the repository level. Repeated binaries from one build are not independent.
- Use real repositories for relevance and generated corpora for boundary and
  adversarial coverage. Generated data cannot substitute for a required real
  holdout.
- A workload record describes shape and timing; it is not a correctness
  oracle. Execute, load, or structurally validate every linked artifact.
