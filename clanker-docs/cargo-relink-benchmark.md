# Measuring Cargo relinks on Linux

Run the benchmark on the filesystem used for the build. It makes a new
directory for the source, target directories, caches and logs on each run.
Use the Cargo toolchain that drives the project. The nightly in issue #3
was `nightly-2026-11-07` (Cargo commit `111443f3d`). The harness needs
Python 3.9+, Clang with `--ld-path` support and a native Linux ELF target.

Build the candidate and the comparison binary with the same release profile
and features. Supply absolute paths to those binaries. For a synthetic
executable with an additional 1 GiB of debug data, run:

```sh
RUSTUP_TOOLCHAIN=nightly-2026-11-07 python3 scripts/bench-cargo-relinks.py \
  --bald /path/to/candidate/bald --baseline /path/to/previous/bald \
  --directory /path/on/zfs/bench --payload-mib 1024 --edits 12
```

The payload is assembled once and linked into every executable. Start with
`--payload-mib 0` for a smoke test. Each case keeps its own build artifacts
and cache, so allow several times the executable size in free space.

For an actual project, prepare a second version of one tracked source file
with a small representative edit. The harness checks out the project's
committed HEAD into the benchmark directory and alternates the two versions
there. Submodules, dependencies outside the checkout and untracked build
inputs must be available to that checkout. The harness builds the binary
without launching the game.

```sh
python3 scripts/bench-cargo-relinks.py \
  --project /path/to/game --manifest Cargo.toml --bin game \
  --edit src/player.rs --alternate /path/to/edited-player.rs \
  --bald /path/to/candidate/bald --baseline /path/to/previous/bald \
  --directory /path/on/zfs/bench --edits 12
```

The cases rotate order on each edit. **Candidate** uses the default cache
and disables the ELF build ID. **Baseline** uses those same settings on the
previous linker. **Workaround** uses the previous linker, one explicit cache
per output outside Cargo's disposable directory, and a SHA-1 build ID.
Omitting `--baseline` compares the candidate's default settings with the
workaround on the same binary.

Time runs from launching Cargo through its exit. The first two builds per
case are recorded separately from the warm median. Compare those builds for
cold costs and the remaining builds for edit latency. Use `--pause-ms 1000` for a second run with a one-second
idle interval before each edit, outside the timer. The synthetic project
also runs each executable and checks its output outside the timer.

The printed results directory contains:

- `environment.json` with the kernel, filesystem, tool versions and, on ZFS
  where the tools are available, dataset and block-cloning settings.
- `samples.jsonl` with every elapsed time, ELF size, verdict and path to
  the raw linker log. A patch edits the existing layout. A re-place link
  recomputes affected placement incrementally. Full links are included in
  the median. Inspect their decline reasons in the logs.
- The per-build logs. A candidate link that captures a snapshot reports
  `output retention: read lease` or `output retention: reflink`. A lease
  moves the copy into teardown. A subsequent Cargo build can still wait
  for unfinished teardown.

Share the JSON files and the linker logs to compare machines. Repeat in a
fresh run directory to check timing variability. Remove a completed run's
directory to reclaim its build artifacts.
