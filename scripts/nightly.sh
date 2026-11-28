#!/usr/bin/env bash
# Every bald test and bug hunt, in stages, with one pass/fail summary.
#
#   scripts/nightly.sh OUT [STAGE...]
#
# Run on a host prepared by scripts/provision-test-env.sh; its env.sh is
# sourced from $BALD_TEST_PREFIX (default /opt/bald-test). Each stage logs to
# OUT/STAGE.log; OUT/summary.txt lists the results and the script exits
# nonzero when any stage failed. With no STAGE, all of them run, in order:
#
#   build      ci-test and release bald binaries
#   suite      `cargo test -p bald`, minus the cases that need LLVM 22
#   llvm22     those cases, with LLVM 22 first on PATH
#   verify     the suite with verify-output.py checking every output; fails
#              on a rejection not in scripts/expectations/nightly/verify-allowed.tsv
#   relink     the suite with verify-relink.py: every link's null and patch
#              relinks against full links (BALD_RELINK_SAMPLE thins it)
#   gnu-ld     binutils' own `make check-ld` with bald as ld, failing when a
#              case in scripts/expectations/gnu-ld-testsuite/bald-passes.txt
#              stops passing
#   gnu-ld-cross  the same for the AArch64, RISC-V, LoongArch and POWER
#              cross targets, gated on bald-passes-TRIPLE.txt beside it
#   gold       GNU gold's separate native end-to-end suite; regression gate
#              in scripts/expectations/gold-testsuite/bald-passes.txt
#   ld64       opt-in on macOS: Apple's suite against the public SDK;
#              survey mode until BALD_LD64_EXPECT names an observed pass gate
#   ld64-cross  SDK-free Apple fixtures on arm64/x86-64, using LLD and Unicorn;
#              gate in scripts/expectations/ld64-cross/bald-passes.txt
#   rad        RAD Linker's original Linux-enabled PE/COFF tests;
#              gate in scripts/expectations/rad-testsuite/bald-passes-linux.txt
#   mold       mold's test suite with bald as ld and as ld.lld, GNU ld and
#              LLD as the references, on x86-64 and under QEMU on AArch64,
#              RISC-V, LoongArch and POWER; fails when a test in
#              scripts/expectations/mold-testsuite/bald-passes.txt stops passing
#   wild       Wild's integration tests with bald standing in for wild, on
#              the same architectures; fails when a test in
#              scripts/expectations/wild-testsuite/bald-passes.txt stops passing
#   fuzz       every scripts/fuzz-*.py for $BALD_FUZZ_SECONDS (default 300)
#              each, seed $BALD_FUZZ_SEED (default the day of the year);
#              fuzz-relocations only with BALD_FUZZ_CONTROL, a baseline bald
#
# The verify and relink stages run every link in a child process; a few tests
# that watch the link's own process (interrupts, warning delivery, colour)
# fail by design there, so those stages judge the hooks' logs, not the test
# results.
set -uo pipefail

if [ $# -lt 1 ]; then
  sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'
  exit 2
fi
out=$(mkdir -p "$1" && cd "$1" && pwd)
shift
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
prefix=${BALD_TEST_PREFIX:-/opt/bald-test}
if [ -f "$prefix/env.sh" ]; then
  # shellcheck source=/dev/null
  . "$prefix/env.sh"
else
  echo "warning: $prefix/env.sh missing; run scripts/provision-test-env.sh" >&2
fi
# As in scripts/test-all.sh: the stages outside cargo compare bald's links
# with GNU ld's, LLD's and recorded expectations.
export BALD_PERSONALITY=gnu
export BALD_INTERNAL_REPLACE_SPACING=0
export BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL=0
stages=("$@")
[ ${#stages[@]} -eq 0 ] && stages=(build suite llvm22 verify relink gnu-ld gnu-ld-cross gold ld64-cross rad mold wild fuzz)

# Cases whose inputs need clang 22 (LoongArch PCADD, authenticated pointers and
# CFGuard feature symbols); clang 22 in turn lacks the clang 18
# profiling runtime the rest assume.
llvm22_tests=(
  authenticated_pointer_addends_retain_their_literal
  loongarch32_runtime_weak_tls_pcadd_pairs_reach_their_got_slots
  loongarch_pcadd_checks_high_part_carry_before_truncation
  x64_guard_entry_metadata
  arm64_guard_entry_metadata
  i386_guard_entry_metadata
)
skip_llvm22=()
for name in "${llvm22_tests[@]}"; do skip_llvm22+=(--skip "$name"); done
cargo_test=(cargo test --locked --profile ci-test -p bald -p bald-macho --no-fail-fast)
fuzz_seconds=${BALD_FUZZ_SECONDS:-300}
fuzz_seed=${BALD_FUZZ_SEED:-$(date +%j)}

stage_build() {
  # The ci-test bald reads the BALD_INTERNAL_* test hooks; release does not.
  cargo build --locked --profile ci-test -p bald -p bald-macho --features bald/test-hooks &&
    cargo build --locked --release -p bald
}

stage_suite() {
  "${cargo_test[@]}" -- "${skip_llvm22[@]}"
}

# The test binaries are built with the usual PATH and then run with LLVM 22
# first on it: bald's build script reruns when PATH changes, and a rebuild
# would be a second copy of every test binary.
stage_llvm22() {
  local bin=${BALD_TEST_LLVM22_BIN:?run provision-test-env.sh} failed=0 exe
  local executables
  executables=$("${cargo_test[@]}" --no-run --message-format=json |
    python3 -c 'import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("profile", {}).get("test") and message.get("executable"):
        print(message["executable"])')
  for exe in $executables; do
    # From the package directory, as cargo runs them.
    (cd "$root/crates/bald" && PATH="$bin:$PATH" "$exe" --exact "${llvm22_tests[@]}" --quiet) ||
      { echo "FAILED: $exe"; failed=1; }
  done
  return $failed
}

stage_verify() {
  local log=$out/verify.jsonl
  rm -f "$log"
  BALD_INTERNAL_VERIFY_OUTPUT=$root/scripts/verify-output.py BALD_VERIFY_LOG=$log \
    BALD_VERIFY_KEEP=$out/verify-rejected "${cargo_test[@]}" -- "${skip_llvm22[@]}"
  python3 - "$log" scripts/expectations/nightly/verify-allowed.tsv <<'EOF'
import json, os, sys
allowed = {tuple(line.rstrip("\n").split("\t")[:2]) for line in open(sys.argv[2])
           if line.strip() and not line.startswith("#")}
checked = rejected = 0
for line in open(sys.argv[1]):
    record = json.loads(line)
    checked += 1
    name = os.path.basename(record["output"])
    for rule, message in record["problems"]:
        if (rule, name) not in allowed:
            rejected += 1
            print(f"rejected: {rule} {name}: {message}")
print(f"verify: {checked} outputs checked, {rejected} unexpected rejections")
sys.exit(1 if rejected else 0)
EOF
}

stage_relink() {
  local log=$out/relink.jsonl
  rm -f "$log"
  BALD_INTERNAL_VERIFY_OUTPUT=$root/scripts/verify-relink.py BALD_RELINK_INCREMENTAL=1 \
    BALD_RELINK_LOG=$log BALD_RELINK_KEEP=$out/relink-mismatches \
    "${cargo_test[@]}" -- "${skip_llvm22[@]}"
  python3 - "$log" <<'EOF'
import collections, json, sys
paths, problems, replayed = collections.Counter(), [], 0
for line in open(sys.argv[1]):
    record = json.loads(line)
    if "skipped" in record:
        continue
    replayed += 1
    for step in record["steps"]:
        paths[step["path"]] += 1
    if "problem" in record:
        problems.append(record["problem"])
for problem in problems:
    print("mismatch:", problem)
print(f"relink: {replayed} links replayed; relinks by path {dict(paths)}; "
      f"{len(problems)} mismatches")
sys.exit(1 if problems else 0)
EOF
}

stage_gnu-ld() {
  python3 scripts/difftest-gnu-ld-testsuite.py "${BALD_GNU_LD_WORK:-$out/gnu-ld}" \
    --bald target/ci-test/bald --expect scripts/expectations/gnu-ld-testsuite/bald-passes.txt
}

stage_gold() {
  uv run --managed-python --script scripts/difftest-gold-testsuite.py "${BALD_GOLD_WORK:-$out/gold}" \
    --bald target/ci-test/bald --expect scripts/expectations/gold-testsuite/bald-passes.txt \
    --semantic-expect scripts/expectations/gold-testsuite/semantic-passes.txt
}

stage_ld64() {
  local arguments=(--report-only)
  if [ -n "${BALD_LD64_EXPECT:-}" ]; then
    arguments=(--expect "$BALD_LD64_EXPECT")
  fi
  uv run --managed-python --script scripts/difftest-ld64-testsuite.py "${BALD_LD64_WORK:-$out/ld64}" \
    --mode native --bald target/release/bald "${arguments[@]}"
}

stage_ld64-cross() {
  uv run --managed-python --script scripts/difftest-ld64-testsuite.py "${BALD_LD64_CROSS_WORK:-$out/ld64-cross}" \
    --mode cross --bald target/ci-test/bald --expect scripts/expectations/ld64-cross/bald-passes.txt \
    --assertions-expect scripts/expectations/ld64-cross/bald-assertions.txt
}

stage_rad() {
  uv run --managed-python --script scripts/difftest-rad-testsuite.py "${BALD_RAD_WORK:-$out/rad}" \
    --bald target/ci-test/bald --expect scripts/expectations/rad-testsuite/bald-passes-linux.txt
}

cross_targets=(aarch64-linux-gnu riscv64-linux-gnu loongarch64-linux-gnu powerpc64le-linux-gnu)

stage_gnu-ld-cross() {
  local failed=0 target
  for target in "${cross_targets[@]}"; do
    echo "== $target"
    python3 scripts/difftest-gnu-ld-testsuite.py "${BALD_GNU_LD_WORK:-$out/gnu-ld}" \
      --target "$target" --bald target/ci-test/bald \
      --expect "scripts/expectations/gnu-ld-testsuite/bald-passes-$target.txt" || failed=1
  done
  return $failed
}

stage_mold() {
  PATH=${BALD_TEST_CROSS_BIN:?run provision-test-env.sh}:$PATH \
    python3 scripts/difftest-mold-testsuite.py "${BALD_MOLD_WORK:-$out/mold}" \
    --bald target/ci-test/bald --gnu-ld "${BALD_REFERENCE_GNU_LD:-/usr/bin/ld.bfd}" \
    --arch all --expect scripts/expectations/mold-testsuite/bald-passes.txt
}

stage_wild() {
  PATH=${BALD_TEST_CROSS_BIN:?run provision-test-env.sh}:$PATH \
    python3 scripts/difftest-wild-testsuite.py "${BALD_WILD_WORK:-$out/wild}" \
    --bald target/ci-test/bald --arch all \
    --expect scripts/expectations/wild-testsuite/bald-passes.txt
}

stage_fuzz() {
  local failed=0 lld
  lld=$(python3 scripts/reference_lld.py ld.lld)
  for fuzzer in scripts/fuzz-*.py; do
    local name arguments=()
    name=$(basename "$fuzzer" .py)
    case $name in
      fuzz-link-inputs)
        arguments=(target/release/bald "$out/$name" --seconds "$fuzz_seconds") ;;
      fuzz-pe-relink-behavior)
        # Sets a test hook, which only the ci-test build reads.
        arguments=(--bald target/ci-test/bald --seed "$fuzz_seed" --seconds "$fuzz_seconds") ;;
      fuzz-relocations)
        # Compares two bald builds: needs the control one.
        if [ -z "${BALD_FUZZ_CONTROL:-}" ]; then
          echo "== $name: skipped (set BALD_FUZZ_CONTROL to a baseline bald)"
          continue
        fi
        arguments=("$BALD_FUZZ_CONTROL" target/release/bald --seeds 50) ;;
      *)
        arguments=("$fuzz_seconds" "$fuzz_seed")
        if [ "$name" = fuzz-script-synthetic ]; then
          # Its verifier runs through a test hook, which only ci-test reads.
          arguments+=(--bald target/ci-test/bald)
        elif grep -q -- '--bald' "$fuzzer"; then
          arguments+=(--bald target/release/bald)
        fi
        if [ "$name" = fuzz-script-synthetic ]; then
          arguments+=(--gnu-ld "${BALD_REFERENCE_GNU_LD:-ld}" --lld "$lld")
        fi ;;
    esac
    echo "== $name"
    if ! timeout $((fuzz_seconds * 3 + 600)) uv run --script "$fuzzer" \
        "${arguments[@]}" > "$out/$name.log" 2>&1; then
      echo "   FAILED: see $out/$name.log"
      failed=1
    fi
  done
  return $failed
}

status=0
: > "$out/summary.txt"
for stage in "${stages[@]}"; do
  start=$(date +%s)
  if "stage_$stage" > "$out/$stage.log" 2>&1; then
    result=pass
  else
    result=FAIL
    status=1
  fi
  line="$(printf '%-8s %-5s %5ss' "$stage" "$result" $(($(date +%s) - start)))"
  echo "$line" | tee -a "$out/summary.txt"
  tail -n 3 "$out/$stage.log" | sed 's/^/    /' >> "$out/summary.txt"
done
exit $status
