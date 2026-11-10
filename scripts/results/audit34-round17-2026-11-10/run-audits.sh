#!/usr/bin/env bash
set -euo pipefail
# Optional tool/sysroot setup; each audit target documents required tools.
if [[ -n "${BALD_AUDIT_ENV:-}" ]]; then source "$BALD_AUDIT_ENV"; fi
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_PROFILE_DEV_DEBUG_ASSERTIONS=true CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
audit_log=$(mktemp)
trap 'rm -f "$audit_log"' EXIT
cargo test --locked -p bald --test audit34_gccltores --test audit34_fixregress14 --test audit34_incrrun --test audit34_textrelrun --test audit34_lldinsert2 --test audit34_round17 --test audit34_elfregress --test audit34_nonelfregress --test audit34_r34script --test audit34_lldinsert --test audit34_relroall --test audit34_ltoxarch --test audit34_datarelrun --test audit34_batches --test audit34_fixregress13 --test audit34_perf --test audit34_icf --test audit34_insertrun2 --test audit34_insertrun3 --test audit35_a64 --test audit35_async --test audit35_gnures --test audit35_incr --test audit35_nonelf --test audit35_script -- --nocapture 2>&1 | tee "$audit_log"
if rg -i 'skipping:' "$audit_log"; then
    echo 'Audit run contained skips; it does not qualify the complete matrix.' >&2
    exit 1
fi
