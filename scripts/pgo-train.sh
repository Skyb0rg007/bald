#!/bin/sh
# Regenerate this compiler host's PGO profile: build instrumented, link a training corpus,
# merge. Usage: scripts/pgo-train.sh <linker-invocation> [...]
#   e.g. scripts/pgo-train.sh 'target-pgo/release/bald -o /tmp/out @link.rsp'
# Each argument is run as a shell command with the instrumented binary at
# target-pgo/release/bald.
#
# Several runs may train concurrently (scripts/pgo-select.sh does): build the
# instrumented binary once with BALD_PGO_BUILD_ONLY=1, then run each with
# BALD_PGO_PREBUILT=1 and BALD_PGO_OUT=<file> so it writes only that profile and
# its two key files (<file>.source-key, <file>.toolchain-key) instead of
# installing into pgo/. Concurrent runs cost about 10% each in wall time.
#
# Training is not reproducible: rerunning this on unchanged source produces a
# different profile and a measurably different binary, because instrumentation
# counts rayon's idle spin loops along with real work. scripts/pgo-select.sh
# retrains as a measured choice among several draws, with the committed
# profile in the running, rather than accepting one unlabelled sample.
#
# Train on links that look like your real ones —
# the committed x86-64 Linux profile was trained on the benchmark suite's six workloads
# (many-object, archive, C++ -g, mold self-link with and without
# --gc-sections), one giant-symbol DSO, and the incremental ladder.
set -e
if [ "$#" -eq 0 ]; then
    echo "usage: scripts/pgo-train.sh <linker-invocation> [...]" >&2
    echo "example: scripts/pgo-train.sh 'scripts/pgo-corpus.sh \"$PWD/target-pgo/release/bald\"'" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
. "$PWD/scripts/pgo-profile-paths.sh"
SOURCE_KEY_BEFORE=$(./scripts/pgo-source-key.py)
TOOLCHAIN_KEY=$(./scripts/pgo-source-key.py --toolchain)
PGO_TMPROOT=${BALD_PGO_TMPDIR:-}
if [ -z "$PGO_TMPROOT" ]; then
    # Instrumented links retain one raw profile per forked process until the
    # final merge. Prefer tmpfs when it has at least 1 GiB free; the desktop
    # runtime tmpdir can be much smaller and LLVM silently loses profiles when
    # it fills. BALD_PGO_TMPDIR remains the explicit override.
    shm_avail=$(df -Pk /dev/shm 2>/dev/null | awk 'NR == 2 { print $4 }')
    if [ -d /dev/shm ] && [ -w /dev/shm ] \
        && [ "${shm_avail:-0}" -ge 1048576 ] 2>/dev/null; then
        PGO_TMPROOT=/dev/shm
    else
        PGO_TMPROOT=${TMPDIR:-/tmp}
    fi
fi
PROF=$(mktemp -d "$PGO_TMPROOT/bald-pgo-prof.XXXXXX")
PROFILE_STAGE=""
KEY_STAGE=""
TOOLCHAIN_STAGE=""
cleanup() {
    rm -rf "$PROF"
    [ -z "$PROFILE_STAGE" ] || rm -f "$PROFILE_STAGE"
    [ -z "$KEY_STAGE" ] || rm -f "$KEY_STAGE"
    [ -z "$TOOLCHAIN_STAGE" ] || rm -f "$TOOLCHAIN_STAGE"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for name in $(env | sed 's/=.*//' | LC_ALL=C sort); do
    case "$name" in
        CARGO_BUILD_*|CARGO_PROFILE_*) unset "$name" ;;
    esac
done
unset CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS CARGO_TARGET_DIR MAKEFLAGS MFLAGS \
    NUM_JOBS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS
SELF_LINK_FLAGS=
case $(rustc -vV | sed -n 's/^host: //p') in
    *-linux-gnu) SELF_LINK_FLAGS=' -Clink-arg=-Wl,-z,pack-relative-relocs' ;;
esac
# Build scripts and procedural macros also execute instrumented code during
# compilation. Keep their profiles outside the actual linker training corpus.
mkdir "$PROF/build" "$PROF/run"
# The rustc flags name the profile directory, so a prebuilt binary must not be
# rebuilt by a concurrent run with a different one.
if [ "${BALD_PGO_PREBUILT:-0}" != 1 ]; then
    LLVM_PROFILE_FILE="$PROF/build/%p-%m.profraw" \
    RUSTFLAGS="-Cprofile-generate=$PROF/build$SELF_LINK_FLAGS" \
        cargo build --release --locked --target-dir target-pgo
fi
if [ "${BALD_PGO_BUILD_ONLY:-0}" = 1 ]; then
    exit 0
fi
# The linker forks before doing the real work. Parent and child otherwise
# inherit the same default profile filename and can concurrently corrupt it;
# give every process its own raw file and let llvm-profdata merge them below.
if [ -n "${BALD_PGO_SHARDS:-}" ]; then
    # Each command runs once per shard, all at once, as BALD_CORPUS_SHARD=1..N
    # (see scripts/pgo-corpus.sh). Profiles are additive, so the merge below
    # equals a sequential run of the whole corpus.
    for cmd in "$@"; do
        SHARD_PIDS=""
        shard=1
        while [ "$shard" -le "$BALD_PGO_SHARDS" ]; do
            BALD_CORPUS_SHARD=$shard LLVM_PROFILE_FILE="$PROF/run/%p-%m.profraw" \
                sh -c "$cmd" &
            SHARD_PIDS="$SHARD_PIDS $!"
            shard=$((shard + 1))
        done
        for pid in $SHARD_PIDS; do wait "$pid"; done
    done
else
    for cmd in "$@"; do LLVM_PROFILE_FILE="$PROF/run/%p-%m.profraw" sh -c "$cmd"; done
fi
# The profraw files carry the LLVM version of the rustc that BUILT the
# instrumented binary, so the merge must use that same toolchain's
# llvm-profdata. Globbing the toolchain dir and taking the first hit picked
# whatever sorted first — here a 1.89-era Solana toolchain (LLVM 20) merging
# profiles emitted by stable (LLVM 21). Ask rustc where it lives instead.
PROFDATA="$(rustc --print sysroot)/lib/rustlib/$PGO_HOST/bin/llvm-profdata"
[ -x "$PROFDATA" ] || { echo "no llvm-profdata in $(rustc --print sysroot) — rustup component add llvm-tools"; exit 1; }
# --sparse drops functions that never ran in training (about 90% of the
# records, 80% of the counters): the archive shrinks about tenfold. LLVM
# compiles a function with no record normally rather than as cold.
"$PROFDATA" merge --sparse -o "$PROF/bald.profdata" "$PROF/run"/*.profraw

# Do not label a mixed-source training run as valid. The old profile remains
# untouched if an editor or another process changes a release input while the
# instrumented corpus is running.
SOURCE_KEY_AFTER=$(./scripts/pgo-source-key.py)
if [ "$SOURCE_KEY_BEFORE" != "$SOURCE_KEY_AFTER" ]; then
    echo "pgo-train: release inputs changed during training; profile not installed" >&2
    echo "  before: $SOURCE_KEY_BEFORE" >&2
    echo "  after:  $SOURCE_KEY_AFTER" >&2
    exit 1
fi

if [ -n "${BALD_PGO_OUT:-}" ]; then
    cp "$PROF/bald.profdata" "$BALD_PGO_OUT"
    printf '%s\n' "$SOURCE_KEY_AFTER" > "$BALD_PGO_OUT.source-key"
    printf '%s\n' "$TOOLCHAIN_KEY" > "$BALD_PGO_OUT.toolchain-key"
    exit 0
fi

PROFILE_STAGE="pgo/.$PGO_PROFILE_STEM.profdata.$$.tmp"
KEY_STAGE="pgo/.$PGO_PROFILE_STEM.source-key.$$.tmp"
TOOLCHAIN_STAGE="pgo/.$PGO_PROFILE_STEM.toolchain-key.$$.tmp"
cp "$PROF/bald.profdata" "$PROFILE_STAGE"
printf '%s\n' "$SOURCE_KEY_AFTER" > "$KEY_STAGE"
printf '%s\n' "$TOOLCHAIN_KEY" > "$TOOLCHAIN_STAGE"
# Profile first is the safe ordering: a concurrent build seeing the previous
# key either rejects the new profile or knows both profiles match the source.
uv run --managed-python --script scripts/pgo-storage.py pack "$PROFILE_STAGE" "$PGO_PROFILE_ARCHIVE"
mv "$PROFILE_STAGE" "$PGO_PROFILE"
PROFILE_STAGE=""
mv "$KEY_STAGE" "$PGO_SOURCE_KEY_FILE"
KEY_STAGE=""
mv "$TOOLCHAIN_STAGE" "$PGO_TOOLCHAIN_KEY_FILE"
TOOLCHAIN_STAGE=""
cleanup
trap - EXIT HUP INT TERM
echo "wrote $PGO_PROFILE"
echo "source $SOURCE_KEY_AFTER"
echo "toolchain $TOOLCHAIN_KEY"
