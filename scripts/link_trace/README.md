# Matched completion-path diagnosis

This Linux-only diagnostic separates work before the output is ready, caller
notification, and cleanup after notification. It uses source probes in Bald and
the pinned Wild checkout, not private Rust layouts or stack-local inspection.
Probes are temporary; do not commit them to either linker's production source.

`instrument.py apply` checks every patch anchor before editing, saves originals
and source patches, and adds the same `probe.rs` module to both builds. It also
checks aggregate crate sizes before applying any edits. Expression wrappers keep
the probes within the writer crate's source limit. Each probe
records `CLOCK_MONOTONIC`, PID/TID, process CPU time, and minor/major faults in a
single stack-formatted write to an inherited memfd. Only coarse phase boundaries
are instrumented. `restore` checks instrumented-file hashes before restoring.

Before applying probes, set `STUDY_ROOT` to a new absolute study directory, create
its `instrumented` and `original-binaries` directories, and save the plain binaries
and their hashes there. Use an otherwise clean runtime source tree. For example:

```sh
python3 scripts/link_trace/instrument.py apply --bald . \
  --wild /home/user/reference/wild --state "$STUDY_ROOT/source"
bash scripts/build-release.sh
cp target/release/bald "$STUDY_ROOT/instrumented/bald"
bash scripts/build-reference-linker.sh wild
cp /home/user/reference/wild/target/release/wild "$STUDY_ROOT/instrumented/wild"
python3 scripts/link_trace/instrument.py restore --bald . \
  --wild /home/user/reference/wild --state "$STUDY_ROOT/source"
bash scripts/build-release.sh
```

Restore Wild's saved plain executable too. Verify restored source and binary
hashes before proceeding. Keep the source patches, common probe, build logs, pins,
and frozen binaries with the study. Do not build, edit source, fetch, profile, or
run competing studies during observations.

```sh
python3 -m unittest discover -s scripts/link_trace -p 'test_*.py' -v
python3 scripts/link_trace/run.py \
  --bald-plain "$STUDY_ROOT/original-binaries/bald" \
  --bald-trace "$STUDY_ROOT/instrumented/bald" \
  --wild-plain "$STUDY_ROOT/original-binaries/wild" \
  --wild-trace "$STUDY_ROOT/instrumented/wild" \
  --input-root /home/user/reference/mold-readme-21882261/bench \
  --output-dir "$STUDY_ROOT/observations" --rounds 3
python3 scripts/link_trace/report.py "$STUDY_ROOT/observations"
```

The fixed study covers Blender/Godot release, fresh/reused ext4 output, fork and
no-fork, explicit LLD semantics, automatic worker policies, and a disabled Bald
cache. Plain controls expose probe/build perturbation. This is unscored diagnosis,
not an efficacy test or rival qualification. Do not extend unchanged rounds.

The observer starts a small shell with a ready/go handshake, then measures through
the original process's pidfd exit event. It acts as a subreaper and waits for every
descendant before the next observation. Reaping timestamps are upper bounds on
cleanup completion, not exact kernel exit times. Native startup checks run after
draining. Per-linker plain/diagnostic images must match, each image must remain
stable, dynamic exports must match across arms, and reused outputs must keep their
inodes. Missing probes, failed descendants, and validation failures stop the study.

`observations.json` preserves every source event and observer receipt, including
warmups. `trace.json` opens in Perfetto or Chrome's trace viewer. `timeline.html`
is a standalone view with hover details. `report.txt` gives median wall intervals.
Internal linker phases differ; compare broad readiness/writer boundaries first.
CPU and fault counters belong to a process and reset at fork. They describe
aggregate parallel work, not additive critical-path shares. Writer rendering and
hashing may overlap, so their boundaries are not identical between linkers.
