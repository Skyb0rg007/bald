> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Current integrated qualification

Frozen production `15e53a1287db8943203a0333402ac1974db674c8` passes the [functional qualification](15e53a1287db-functional/validation.md) and [all 38 performance controls](performance.md). The complete 237-path production manifest, both immutable linker hashes, all 230 input hashes, and start/end source guards bind this acceptance to that source. Later publication commits require an explicit production-content comparison; these receipts are not reattributed to another source.

The functional packet passes the selected 100 plus 35 incoming methods, a 100-method repeat (95 debug CLI and five static package tests), all 395 frozen methods in the prior 36 suites, five FIXREGRESS6 checks and five runtime/header neighbours. Repeated and overlapping coverage does not enlarge the selected repair count. An initial missing-tool environment attempt is retained as rejected history; only the complete pinned-environment replay qualifies.

The performance packet uses the original 38 controls, three alternating pairs and the unchanged strict less-than-1% instruction budget. All 228 instrumented links pass; the maximum paired median increase is 0.984469%. Thirty-two controls produce identical bytes and six satisfy their predeclared semantic oracles. The seven diagnostic controls and cross-version cache proof also pass.

The [self-contained historical f1 snapshot](../historical-f1e59/README.md) preserves the original acceptance byte for byte. Earlier integration checkpoints remain separate:

- `5d88305c288a` — interrupted scout: [record](5d88305c288a-intermediate/validation.md).
- `7ae214d72d5b` — superseded debug/check packet: [record](7ae214d72d5b-intermediate/validation.md).
- `b269574c970f` — functional passed; performance rejected: [record](b269574c970f-functional/validation.md).
- `15e53a1287db` — current functional and performance acceptance: [record](15e53a1287db-functional/validation.md).

Rejected diagnostics and their source boundaries remain listed in the [performance record](performance.md). No CI workflow was dispatched.
