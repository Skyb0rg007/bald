#!/usr/bin/env bash
# One entry point for the validation set.
#
# Default: the full cargo test suite with a SKIP CENSUS listing the tests that
# bailed early ("skipping: ..."), which would otherwise pass silently.
#
# --full additionally runs the native and cross-architecture differential
# sweeps, fuzzers, the incremental soak, and the self-host build (bald links
# bald, byte-identical to the reference link).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# Tests inspect local fixtures; inherited debug servers can stall objdump.
export DEBUGINFOD_URLS=

# Direct Python suites need the GNU personality just as Cargo tests do.
# LLD-named drivers and explicit personality tests override this themselves.
export BALD_PERSONALITY=gnu
# As in .cargo/config.toml: tests compare links, not their times.
export BALD_INTERNAL_REPLACE_SPACING=0
# CI pins Node 24; older V8 rejects the wasm64 table and memory limits.
[ ! -x /opt/node24/bin/node ] || export PATH="/opt/node24/bin:$PATH"
# PE harnesses find MinGW ld on PATH; Ubuntu's lacks 2.44's layout and i386pe scripts.
PINNED_MINGW_LD=${BALD_REFERENCE_MINGW_LD:-${BALD_TEST_PREFIX:-/opt/bald-test}/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld}
[ ! -x "$PINNED_MINGW_LD" ] || export PATH="$(dirname "$PINNED_MINGW_LD"):$PATH"

# Keep orphaned linker cleanup processes out of a container's PID 1.
# The launcher leaves the production fork and teardown paths unchanged.
if [ "$(uname -s)" = Linux ] && [ "${BALD_TEST_SUBREAPER:-}" != 1 ]; then
    exec uv run --managed-python --script scripts/test-subreaper.py bash scripts/test-all.sh "$@"
fi

FULL=0
[ "${1:-}" = "--full" ] && FULL=1
# Per-fuzzer budget in the --full sweep. Short by default so the gate stays
# runnable; raise it for a real soak (FUZZ_SECS=300 scripts/test-all.sh --full).
FUZZ_SECS=${FUZZ_SECS:-20}

# GNU rows of some harnesses expect the pinned GNU ld 2.44 (scripts/setup.sh).
# Not gate-wide: that build is x86_64-only, and others need the host's emulations.
PINNED_GNU_LD=${BALD_REFERENCE_GNU_LD:-${BALD_TEST_PREFIX:-/opt/bald-test}/binutils-2.44/bin/ld}
with_pinned_gnu_ld() {
    if [ -x "$PINNED_GNU_LD" ]; then PATH="$(dirname "$PINNED_GNU_LD"):$PATH" "$@"; else "$@"; fi
}

LOG=
CORRECTNESS_AUDIT_OUTPUTS=
TEST_TMPDIR_BASE=
cleanup_test_all() {
    local status=$?
    [ -z "$CORRECTNESS_AUDIT_OUTPUTS" ] || rm -rf -- "$CORRECTNESS_AUDIT_OUTPUTS"
    [ -z "$LOG" ] || rm -f -- "$LOG"
    [ -z "$TEST_TMPDIR_BASE" ] || rm -rf -- "$TEST_TMPDIR_BASE"
    return "$status"
}
trap cleanup_test_all EXIT
source scripts/test-tmpdir.sh
select_test_tmpdir || exit 1
LOG=$(mktemp) || exit 1

if [ "$(uname -s)" = Linux ]; then
    echo "== test process reaping =="
    uv run --managed-python --script scripts/test-test-subreaper.py || exit 1
    echo
fi

echo "== Rust crate-size guard =="
uv run --managed-python --script scripts/check-crate-size.py || exit 1
echo

echo "== Wildcard-import guard =="
uv run --managed-python --script scripts/check-wildcard-imports.py || exit 1
echo

echo "== Rust path-attribute guard =="
uv run --managed-python --script scripts/test-check-path-attributes.py || exit 1
uv run --managed-python --script scripts/check-path-attributes.py || exit 1
echo

echo "== Environment-access guard =="
uv run --managed-python --script scripts/test-check-env-reads.py || exit 1
uv run --managed-python --script scripts/check-env-reads.py || exit 1
echo

echo "== Git file-size guard =="
uv run --managed-python --script scripts/check-git-size.py || exit 1
echo

echo "== benchmark and routing harness checks =="
uv run --managed-python --script scripts/test-publish-crate.py || exit 1
uv run --managed-python --script scripts/test-reference-lld.py || exit 1
uv run --managed-python --script scripts/test-upstream-testsuites.py || exit 1
uv run --managed-python --script scripts/test-rad-testsuite.py || exit 1
uv run --managed-python --script scripts/test-ld64-cross.py || exit 1
uv run --managed-python --script scripts/test-gold-semantics.py || exit 1
uv run --managed-python --script scripts/test-bench-pe.py || exit 1
uv run --managed-python --script scripts/test-bench-rwargs.py || exit 1
uv run --managed-python --script scripts/test-bench-stats.py || exit 1
uv run --managed-python --script scripts/test-bench-captured-apps.py || exit 1
uv run --managed-python --script scripts/test-elf-exports.py || exit 1
uv run --managed-python --script scripts/test-elf-verify.py || exit 1
uv run --managed-python --script scripts/test-large-cpp-corpus.py || exit 1
uv run --managed-python --script scripts/test-bench-exec.py || exit 1
uv run --managed-python --script scripts/test-fuzz-support.py || exit 1
uv run --managed-python --script scripts/test-incremental-elf-oracle.py || exit 1
uv run --managed-python --script scripts/test-linux-portability-gate.py || exit 1
cargo test --locked -p bald-bench || exit 1
uv run --managed-python --script scripts/test-bench-scorecard.py || exit 1
uv run --managed-python --script scripts/test-bench-wasm-linkers.py || exit 1
uv run --managed-python --script scripts/test-bench-wasm-scorecard.py || exit 1
uv run --managed-python --script scripts/test-wasm-captured-benchmarks.py || exit 1
uv run --managed-python --script scripts/test-bench-riscv.py || exit 1
uv run --managed-python --script scripts/test-bench-cross-elf.py || exit 1
uv run --managed-python --script scripts/test-bench-many-core.py || exit 1
uv run --managed-python --script scripts/test-bench-mold-readme.py || exit 1
uv run --managed-python --script scripts/test-bench-cold-inputs.py || exit 1
uv run --managed-python --script scripts/test-bench-article.py || exit 1
uv run --managed-python --script scripts/test-bench-host.py || exit 1
uv run --managed-python --script scripts/test-bench-relink-payback.py || exit 1
uv run --managed-python --script scripts/test-bench-scorecard-family.py || exit 1
uv run --managed-python --script scripts/test-incremental-perf-policy.py || exit 1
uv run --managed-python --script scripts/test-relink-vs-cold.py || exit 1
uv run --managed-python --script scripts/test-replace-sessions.py || exit 1
uv run --managed-python --script scripts/test-wasm-size-report.py || exit 1
uv run --managed-python --script scripts/test-bench-iterate-windows-apps.py || exit 1
uv run --managed-python --script scripts/test-bench-iterate-chromium-windows.py || exit 1
uv run --managed-python --script scripts/test-bench-windows-apps.py || exit 1
uv run --managed-python --script scripts/test-bench-chromium-windows.py || exit 1
uv run --managed-python --script scripts/test-bench-wasm-partial-size.py || exit 1
uv run --managed-python --script scripts/test-wasm-partial-driver.py || exit 1
uv run --managed-python --script scripts/test-pgo-source-key.py || exit 1
uv run --managed-python --script scripts/test-pgo-storage.py || exit 1
uv run --managed-python --script scripts/test-pgo-retain-unchanged.py || exit 1
uv run --managed-python --script scripts/test-route-capture-compiler.py || exit 1
uv run --managed-python --script scripts/test-route-replay-compiler.py || exit 1
echo

echo "== native fuzz harness check =="
# The cargo-fuzz package is outside the workspace, so check it here.
cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked || exit 1
cargo test --manifest-path fuzz/Cargo.toml --test codec_contracts --locked || exit 1
echo

echo "== production release build =="
# Build the shipping ThinLTO configuration once. Tests use the ci-test profile
# below so Cargo does not repeat whole-program optimization for every crate's
# independently linked test harness.
cargo build --release --locked -p bald -p bald-elf -p bald-macho -p bald-pe -p bald-wasm || exit 1
echo

echo "== standalone format binaries =="
uv run --managed-python --script scripts/test-format-binaries.py target/release || exit 1
uv run --managed-python --script scripts/test-elf-link-regressions.py target/release/bald-elf || exit 1
uv run --managed-python --script scripts/test-z8.py target/release/bald-elf || exit 1
uv run --managed-python --script scripts/test-elf-relro-packing.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-load-address-boundaries.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-semantic-backlog.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z3-scripts.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-symbol-metadata.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-gdb-index.py target/release/bald || exit 1
for suite in test-correctness-fourth-ten-elf.py test-correctness-elf-families.py test-correctness-third-ten-scripts.py \
             test-elf-memory-attributes.py \
             test-correctness-explicit-format.py test-correctness-f204.py \
             test-correctness-depfiles.py test-correctness-fifth-gc.py \
             test-correctness-fifth-strings.py test-correctness-fifth-wrap.py test-correctness-lld-wrap-binding.py \
             test-correctness-fifth-search.py test-correctness-fifth-output.py \
             test-correctness-current-fifth-ten.py \
             test-correctness-sixth-elf.py test-correctness-sixth-expanded-elf.py; do
    uv run --managed-python --script "scripts/$suite" target/release/bald || exit 1
done
for suite in test-correctness-script-boundaries.py \
             test-correctness-expression-contracts.py test-correctness-script-provenance.py; do
    python3 "scripts/$suite" target/release/bald || exit 1
done
python3 scripts/test-correctness-third-last-options.py target/release/bald || exit 1
python3 scripts/test-linker-contracts.py target/release/bald || exit 1
python3 scripts/test-gc-marker-contract.py target/release/bald || exit 1
python3 scripts/test-protected-copy-contract.py target/release/bald || exit 1
python3 scripts/test-unwind-address-contract.py target/release/bald || exit 1
python3 scripts/test-riscv-word-contract.py target/release/bald || exit 1
python3 scripts/test-pe-export-address-contract.py target/release/bald || exit 1
python3 scripts/test-pe-rva-address-contract.py target/release/bald || exit 1
python3 scripts/test-protected-function-contract.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-cataloged-options.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-second-cataloged-ten.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-third-cataloged-ten.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-fourth-cataloged-ten.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-final-y.py target/release/bald || exit 1
for suite in test-correctness-f1490.py test-correctness-f1491.py test-correctness-f1492.py test-correctness-f1493.py test-correctness-f1495.py test-correctness-f1496.py test-correctness-marker-gc-policy.py test-correctness-ld-so-conf-cache.py test-correctness-f1512.py test-correctness-f1512-extra.py test-correctness-f1513.py test-correctness-f1514.py test-correctness-f1515.py test-correctness-f1530-f1536.py test-correctness-f1544-f1545.py test-correctness-after1496.py; do
    if [ "$suite" = test-correctness-f1492.py ]; then
        with_pinned_gnu_ld python3 "scripts/$suite" target/release/bald || exit 1
    else
        python3 "scripts/$suite" target/release/bald || exit 1
    fi
done
uv run --managed-python --script scripts/test-correctness-f1494.py target/release/bald || exit 1
python3 scripts/test-correctness-third-last-lto.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z5-lto.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z4-resolution.py target/release/bald || exit 1
python3 scripts/test-correctness-definition-completion.py target/release/bald || exit 1
python3 scripts/test-correctness-ir-comdat-completion.py target/release/bald || exit 1
python3 scripts/test-correctness-unwind-completion.py target/release/bald -k native_throw || exit 1
uv run --managed-python --script scripts/test-elf-conditional-providers.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-f10-f22.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-common-alignment.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-nobits-relro.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-elf-borrowed-tls.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-fifth-cataloged-ten.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-third-open-y-ten.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-second-open-y.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z9.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-dwarf-indirect.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-y-first-ten.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-remaining-x.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z1.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z2.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-process-heap-policy.py target/release || exit 1
echo

echo "== correctness sibling repairs =="
for binary in target/release/bald target/release/bald-elf; do
    python3 scripts/test-correctness-script-siblings.py "$binary" || exit 1
    python3 scripts/test-correctness-cross-script-memory.py "$binary" || exit 1
    python3 scripts/test-correctness-search-dirs.py "$binary" || exit 1
    python3 scripts/test-correctness-relocation-siblings.py "$binary" || exit 1
done
for binary in target/release/bald target/release/bald-macho; do
    python3 scripts/test-correctness-macho-siblings.py "$binary" || exit 1
    uv run --managed-python --script scripts/test-correctness-f578-macho.py "$binary" || exit 1
done
echo

echo "== correctness cross-cutting repairs =="
for binary in target/release/bald target/release/bald-elf; do
    python3 scripts/test-correctness-tls-reuse.py "$binary" || exit 1
    python3 scripts/test-correctness-expression-demands.py "$binary" || exit 1
done
python3 scripts/test-correctness-cross-frontends.py target/release/bald || exit 1
python3 scripts/test-correctness-cross-frontends.py target/release/bald-elf -k Script || exit 1
python3 scripts/test-correctness-cross-frontends.py target/release/bald-pe -k Pe || exit 1
python3 scripts/test-correctness-cross-options.py target/release/bald || exit 1
for format in elf wasm; do
    BALD_TEST_FORMAT="$format" python3 scripts/test-correctness-cross-options.py "target/release/bald-$format" || exit 1
done
python3 scripts/test-correctness-native-identities.py target/release/bald || exit 1
for format in elf macho pe wasm; do
    BALD_TEST_FORMAT="$format" python3 scripts/test-correctness-native-identities.py "target/release/bald-$format" || exit 1
done

for binary in target/release/bald target/release/bald-elf; do
    python3 scripts/test-correctness-f1567-f1571.py --bald "$binary" || exit 1
    python3 scripts/test-correctness-f1588-f1591.py "$binary" || exit 1
done

# Test both the dispatcher and the shipping format-specific drivers.
for binary in target/release/bald target/release/bald-elf; do
    python3 scripts/test-correctness-audit-arguments.py "$binary" || exit 1
    python3 scripts/test-correctness-locale-cache.py "$binary" || exit 1
done
python3 scripts/test-correctness-audit-inputs.py target/release/bald || exit 1
for format in macho wasm; do
    BALD_TEST_FORMAT="$format" python3 scripts/test-correctness-audit-inputs.py "target/release/bald-$format" || exit 1
done
python3 scripts/test-correctness-audit-matching.py target/release/bald || exit 1
for format in elf; do
    BALD_TEST_FORMAT="$format" python3 scripts/test-correctness-audit-matching.py "target/release/bald-$format" || exit 1
done
CORRECTNESS_AUDIT_OUTPUTS=$(mktemp -d) || exit 1
python3 scripts/test-correctness-audit-outputs.py --bald target/release/bald --out "$CORRECTNESS_AUDIT_OUTPUTS/all" || exit 1
for format in elf pe; do
    python3 scripts/test-correctness-audit-outputs.py --bald "target/release/bald-$format" --format "$format" --out "$CORRECTNESS_AUDIT_OUTPUTS/$format" || exit 1
done
rm -rf "$CORRECTNESS_AUDIT_OUTPUTS"
CORRECTNESS_AUDIT_OUTPUTS=

echo

echo "== required native LTO helper =="
# The LTO tests build their helper into the profile directory on demand;
# this copy serves the scripts. Here a missing LLVM fails instead of skipping.
cargo run --quiet --locked -p bald-lto-build -- || exit 1
export BALD_REQUIRE_NATIVE_LTO=1
uv run --managed-python --script scripts/test-lto-multi-module.py target/release/bald || exit 1
echo

# These are Linux-capable checks for failures first found on macOS. The gate
# deliberately uses a symlinked temporary directory and rejects skip-passes.
if [ "$(uname -s)" = Linux ]; then
    echo "== required cross-format portability regressions =="
    uv run --managed-python --script scripts/test-linux-portability.py || exit 1
    echo
fi

echo "== Mach-O relocation verifier =="
# Every relocation of a C/C++ corpus, checked in the linked output.
uv run --managed-python --script scripts/test-verify-macho-relocs.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-macho-link-regressions.py target/release/bald || exit 1
for suite in test-macho-absolute-export-contract.py test-pe-relative-addend-contract.py \
             test-elf-absolute-copy-contract.py test-elf-tls-merge-contract.py; do
    python3 "scripts/$suite" target/release/bald || exit 1
done
uv run --managed-python --script scripts/test-macho-list-bytes.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-macho-link-audit.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-macho-link-followup.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-macho-backlog.py target/release/bald || exit 1
python3 scripts/test-f112-tuples.py target/release/bald || exit 1
python3 scripts/test-f109-cache.py target/release/bald || exit 1
python3 scripts/test-f107-binary.py target/release/bald || exit 1
python3 scripts/test-f110-search.py target/release/bald || exit 1
python3 scripts/test-pe-cache-generation.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-z6-macho.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-last-ten-macho.py target/release/bald || exit 1
python3 scripts/test-correctness-macho-versions.py target/release/bald || exit 1
python3 scripts/test-correctness-macho-sizes.py target/release/bald || exit 1
python3 scripts/test-correctness-tbd-json-schema.py target/release/bald || exit 1
python3 scripts/test-correctness-tbd-selection.py target/release/bald || exit 1
echo

echo "== PE relocation verifier =="
uv run --managed-python --script scripts/test-verify-coff-relocs.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-pe-link-regressions.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-pe-coff-audit.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-pe-def-eof.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-pe-def-identities.py target/release/bald || exit 1
python3 scripts/test-correctness-def-round2.py --bald target/release/bald --output /dev/null || exit 1
python3 scripts/test-correctness-def-whole-import.py target/release/bald /dev/null || exit 1
uv run --managed-python --script scripts/test-correctness-sixth-pe.py target/release/bald -k f14 || exit 1
uv run --managed-python --script scripts/test-correctness-sixth-elf.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-sixth-expanded-pe.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-sixth-expanded-elf.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-pe-coff-edges.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-pe-coff-symbol-audit.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-pe-families.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-last-ten-pe.py target/release/bald || exit 1
with_pinned_gnu_ld uv run --managed-python --script scripts/test-correctness-new-findings.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-pe-auto-import-completion.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-pe-coordinates-completion.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-pe-search-completion.py target/release/bald || exit 1
python3 scripts/test-correctness-pe-guard-completion.py target/release/bald || exit 1
python3 scripts/test-correctness-f1443-f1451.py target/release/bald || exit 1
python3 scripts/test-correctness-properties-completion.py target/release/bald || exit 1
python3 scripts/test-correctness-withdrawn.py target/release/bald || exit 1
python3 scripts/test-correctness-debug-discard-completion.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-sixth-pe.py target/release/bald || exit 1
uv run --managed-python --script scripts/test-correctness-sixth-expanded-pe.py target/release/bald || exit 1
echo

echo "== Wasm semantic regressions =="
for suite in test-wasm.py test-wasm-link-regressions.py test-wasm-link-audit.py \
             test-wasm-link-followups.py test-wasm-link-contract.py test-wasm-gc.py \
             test-incremental-wasm-operands.py test-wasm-repeated-partials.py \
             test-correctness-third-ten-wasm.py test-correctness-fourth-ten-wasm.py; do
    uv run --managed-python --script "scripts/$suite" target/release/bald-wasm || exit 1
done
echo

echo "== test suite =="
# Finish every target so one validation run reports the complete failure set.
# Capture Cargo's status immediately: later commands overwrite PIPESTATUS.
# Without set -e, a failing pipeline still reaches the skip census below.
cargo test --profile ci-test --locked --no-fail-fast -- --nocapture 2>&1 | tee "$LOG" \
    | grep -aE "^(test result|running [0-9]+ tests|error)"
suite_rc=${PIPESTATUS[0]}

echo
echo "== skip census =="
skips=$(grep -ac "skipping:" "$LOG" || true)
echo "test bodies that skip-passed: $skips"
grep -a "skipping:" "$LOG" | sed 's/.*skipping/skipping/' | sort | uniq -c | sort -rn | sed 's/^/  /'

if [ "$suite_rc" -ne 0 ]; then
    echo
    echo "SUITE FAILED (exit $suite_rc)"
    grep -aE "^test .* FAILED|^error: test failed|^error: [0-9]+ targets" "$LOG"
    exit "$suite_rc"
fi

if [ "$FULL" = 1 ]; then
    echo
    echo "== differential sweep (7 semantic + 50 randomized vs GNU ld) =="
    uv run --managed-python --script scripts/difftest.py 50 || exit 1
    echo
    echo "== differential sweep (AArch64/RISC-V, 8 semantic each vs GNU ld) =="
    uv run --managed-python --script scripts/difftest-cross.py || exit 1
    echo
    echo "== differential scale corpus (262k globals vs GNU ld) =="
    uv run --managed-python --script scripts/difftest-scale.py || exit 1
    echo
    echo "== differential sweep (PE, 8 semantic + 30 randomized vs lld-link) =="
    uv run --managed-python --script scripts/difftest-pe.py 30 || exit 1
    echo
    echo "== differential sweep (Mach-O, 30 iterations vs ld64.lld) =="
    uv run --managed-python --script scripts/difftest-macho.py 30 || exit 1
    echo
    echo "== differential sweep (Mach-O ICF, 30 iterations, run with/without folding) =="
    uv run --managed-python --script scripts/difftest-macho-icf.py 30 || exit 1
    echo
    # Short per-fuzzer budgets catch regressions; FUZZ_SECS sets soak duration.
    echo "== fuzz sweep (${FUZZ_SECS}s per fuzzer) =="
    fuzz_fail=0
    for f in fuzz.py fuzz-semantic.py fuzz-relocatable.py fuzz-archive.py \
             fuzz-dso.py fuzz-text.py fuzz-text-semantic.py fuzz-symbol-options.py \
             fuzz-gc-semantic.py fuzz-icf-semantic.py fuzz-comdat-semantic.py \
             fuzz-resolution-semantic.py fuzz-dynamic-semantic.py \
             fuzz-lto-resolution.py fuzz-incremental.py fuzz-tls-semantic.py \
             fuzz-script-sections.py fuzz-script-replace.py fuzz-script-lma.py \
             fuzz-emit-relocs.py fuzz-unwind-semantic.py \
             fuzz-init-order.py fuzz-version-binding.py fuzz-as-needed-semantic.py \
             fuzz-response.py fuzz-macho.py \
             fuzz-macho-semantic.py fuzz-coff.py; do
        printf '  %-24s ' "$f"
        out=$(uv run --managed-python --script "scripts/$f" "$FUZZ_SECS" 2>&1) || fuzz_fail=1
        echo "$out" | tail -1
        echo "$out" | grep -E "^(skipping|\[)" | head -3 | sed 's/^/      /'
    done
    # Exact script layouts gate on crashes and hangs only.
    for f in fuzz-symbolized-elf.py fuzz-symbolized-pe.py fuzz-symbolized-macho.py \
             fuzz-script-exact.py fuzz-incremental-lua.py; do
        printf '  %-24s ' "$f"
        out=$(uv run --managed-python --script "scripts/$f" "$FUZZ_SECS" 2>&1) || fuzz_fail=1
        echo "$out" | tail -1
        echo "$out" | grep -E "^(skipping|[0-9]+ \[)" | head -3 | cut -c1-200 | sed 's/^/      /'
    done
    for arch in aarch64 riscv64; do
        printf '  %-24s ' "fuzz-symbolized-elf.py ($arch)"
        out=$(uv run --managed-python --script scripts/fuzz-symbolized-elf.py "$FUZZ_SECS" --arch "$arch" 2>&1) || fuzz_fail=1
        echo "$out" | tail -1
        echo "$out" | grep -E "^(skipping|[0-9]+ \[)" | head -3 | cut -c1-200 | sed 's/^/      /'
    done
    # PE /incremental patches against scratch links, compared by emulated
    # behaviour: a few seeds per architecture with a patch path.
    for arch in x64 arm64; do
        printf '  %-24s ' "fuzz-pe-relink-behavior.py ($arch)"
        out=$(uv run --managed-python --script scripts/fuzz-pe-relink-behavior.py \
              --arch "$arch" --seeds 1000 --steps 15 --seconds "$FUZZ_SECS" 2>&1) || fuzz_fail=1
        echo "$out" | tail -1
        echo "$out" | grep -E "^(skipping|FINDING)" | head -3 | sed 's/^/      /'
    done
    [ "$fuzz_fail" = 0 ] || { echo "FUZZ SWEEP FAILED"; exit 1; }
    echo
    echo "== incremental soak =="
    uv run --managed-python --script scripts/soak-incremental.py || exit 1
    echo
    echo "== self-host =="
    ./scripts/selfhost.sh || exit 1
    echo
    echo "== execute-what-you-link corpus =="
    ./scripts/corpus-check.sh || exit 1
fi

echo
echo "ALL GREEN (skips above are visible, not hidden)"
