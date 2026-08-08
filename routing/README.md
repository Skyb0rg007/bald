# Workload-routing experiments

This directory contains the **small, reviewable control plane** for routing
experiments. It must not contain cloned corpora, compiler outputs, raw timing
runs, or packed datasets.

## First experiment: worker-pool width

Set `BALD_ROUTE_DIR` to capture one schema-v1 JSON record per successful full
ELF link. Recording is off when the variable is absent or empty. Records omit
input and output paths; `BALD_ROUTE_WORKLOAD_ID`, when supplied by a collector,
is the only free-form identifier.

For a direct linker invocation, sweep widths in interleaved order and execute
every resulting program:

```sh
python3 scripts/route-sweep.py \
  --record-dir /home/user/reference/bald-routing/records \
  --output-root /dev/shm \
  --threads 1,2,4,8,12,16 --runs 11 \
  -- /absolute/path/to/bald @/absolute/path/to/link.rsp
```

For a compiler or linker binary, add `--verify-arg=--version`; repeat
`--verify-arg` when execution needs several arguments.

Large mmap outputs need real backing capacity. Choose `--output-root` on a
filesystem with room for the largest artifact; `/dev/shm` is fast when its
configured size is sufficient. A `SIGBUS` during output population generally
means that backing store filled or imposed a size limit, not a routing verdict.

Use `--verify exists` only for artifacts that cannot be executed directly,
such as shared libraries, and provide an independent structural or load test
in the surrounding corpus harness. The sweep disables Bald's full-link and
null-link caches, forces `--no-fork`, gives every run a fresh temporary output,
requires byte-identical outputs across widths, and reports timings captured
inside Bald before record I/O.

The initial label is the worker width with the lowest interleaved median. Do
not treat it as stable unless its margin survives repeat sessions on a quiet,
identified host.

The default objective is time **after `expand`**, because the intended router
will have the observed archive/object shape only then. Today `--threads`
still controls both expansion and the later phases, so this is an offline
counterfactual, not yet the deployable two-stage policy: different expansion
widths can perturb cache state. Use `--objective total` to study Bald's current
single-pool policy. A later explicit-pool refactor must rerun the experiment
with a fixed bootstrap width and independently forced post-expansion width.

Per-invocation files make concurrent capture atomic but are inefficient for
long-term storage. Validate and compact a completed batch with:

```sh
python3 scripts/route-pack.py \
  /home/user/reference/bald-routing/records \
  /home/user/reference/bald-routing/batch-001.jsonl.gz
```

The packer refuses to overwrite an existing artifact and prints its byte size
and SHA-256. Inspect and back up the pack before using the explicit
`--remove-source` option.

## Data and Git policy

- Keep checkouts, object files, response files, raw JSON records, and packed
  datasets outside the repository. `/.bald-routing/` is ignored as a safe
  local scratch option, but external durable storage is preferred.
- Track a small manifest for each public corpus: upstream URL, immutable
  commit or release, license, toolchain identity, build recipe, expected
  artifact/verifier, and SHA-256 checksums. Regenerate rather than vendor.
- Keep only tiny synthetic sources and hand-audited schema fixtures in Git.
  Do not commit generated objects merely because the source is small.
- Publish a large shareable dataset as a versioned, compressed artifact in
  object/release storage. Track its schema version, byte size, SHA-256, and
  retrieval instructions—not the payload. Git LFS should be an explicit
  repository-wide decision, not an accidental escape hatch.
- Run `python3 scripts/check-git-size.py` before committing. It examines both
  tracked and untracked, non-ignored files and rejects anything over 10 MiB.

## Sampling discipline

The unit of data is a **link invocation**, but the train/validation split is a
whole repository. Otherwise hundreds of near-identical test binaries from one
build can leak into both sides and make the router look more general than it
is. Record the source project separately in the external manifest, cluster or
weight repeated shapes, and retain entire projects as a final holdout.

Real repositories establish relevance. Synthetic corpora establish coverage:
vary input count, input size, archive extraction density, symbol and relocation
counts, debug/merge/unwind volume, output mode, and combinations designed to
fool a one-dimensional threshold.

The workload record is descriptive, not a correctness oracle. Every corpus
must still execute, load, or structurally validate the linked artifact.
