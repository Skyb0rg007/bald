# Matched completion-path diagnosis

This Linux-only diagnostic separates work before the output is ready, caller
notification, and cleanup after notification. It uses source probes in Bald and
the pinned Wild checkout, not private Rust layouts or stack-local inspection.
Probes are temporary; do not commit them to either linker's production source.

`instrument.py apply` adds the same `probe.rs` module to both builds. Each
probe records `CLOCK_MONOTONIC`, PID/TID, process CPU time and faults in one
write to an inherited memfd, at coarse phase boundaries only.

Set `STUDY_ROOT` to a new absolute directory, create its `instrumented` and
`original-binaries` directories, and save the plain binaries there. Use an
otherwise clean source tree:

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

Restore Wild's plain executable too and verify the restored hashes. Do not
build, fetch, profile or run other studies during observations.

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

Plain controls expose probe perturbation; this is unscored diagnosis, not
rival qualification. Reaping timestamps are upper bounds on cleanup
completion, not exact kernel exit times. `trace.json` opens in Perfetto;
`timeline.html` is a standalone view; `report.txt` gives median intervals.
Internal phases differ between linkers, so compare broad readiness/writer
boundaries first. CPU and fault counters reset at fork and describe aggregate
parallel work, not additive critical-path shares.
