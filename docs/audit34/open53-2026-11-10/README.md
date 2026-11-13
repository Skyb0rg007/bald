> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Open53 repairs and validation

All 53 findings were addressed: **52 new repairs and one verified existing repair**. See the [finding report](findings.md). The final code was qualified at `98aa38cbfe4a5916b5568a486074cf1ef743904f` using the immutable optimized executable SHA256 `30441108043ff4948790ef48de32f2eec7fbcc4a05ce2fbcf866f92eb771d707`. All [54 primary regression methods](optimized-candidate-primary-results.json) pass without skips.

All **43 instruction workloads pass** the unchanged strict budget: each workload's median of three paired instruction-count ratios is below a 1% increase. The largest increase is **0.731371%**, for `elf-relr4000`; the corrected cross-input LoongArch GOT workload is **0.707326%**. The order remains AB, BA, AB. See [all counts and boundaries](performance-results.json).

Forty-two workloads produced identical baseline/candidate bytes. The remaining workload intentionally reserves an 8,192-byte writable GOT; its original independent oracle verifies all 1,024 instruction pairs, named target addresses, symbol attributes, payloads and reserved slot contents. Inputs, arguments, correctness checks and thresholds were preserved.

Both cache proofs pass: [five-phase upgrade from the baseline's wrong output](cache-upgrade-results.json), including an unforced rebuild and corrected null reuse, and [private copied-input dense-GOT cold/null reuse](dense-got-cache-proof.json). The latter is functional validation, outside the 43 instruction workloads.

The [build receipt](candidate-build-receipt.json) binds the complete 202-path production delta, including native C++ headers, to Git, the main checkout and the isolated build checkout. The [expanded baseline manifest](baseline-build-inputs-extension.json) covers 3,843 files; its additional hashes use the original pinned Git tree and recorded clean whole-tree build-end witness. The [guard extension](build-input-guard-extension.md) documents the historical scope limitation and unchanged measurement logic. [Ten read-only negative checks](source-guard-negative-checks.json) pass against the actual final receipt.

[Accepted records and verified raw archives](accepted-98aa/raw-archive.json) retain every counter, output hash and cache proof. Rejected attempts remain in [582c](rejected-582c/attempt.json), [0094](rejected-0094/attempt.json) and [a3ea](rejected-a3ea/attempt.json). The [initial preparation](historical-preparation-README.md) and [frozen plan](performance-plan.json) remain reviewable. A [baseline-only LoongArch driver correction](loong-runner-correction.json) restored the exact predeclared LLD baseline images before candidate LoongArch counters; it changed no oracle or budget.

These are software instruction controls for the parent process. LLVMgold's isolated code-generation worker is untraced; the new IR-provenance work runs in the measured parent. This evidence does not claim elapsed-time parity, whole-worker LTO performance, shipping ThinLTO or a full scorecard.
