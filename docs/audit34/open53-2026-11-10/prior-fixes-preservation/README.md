# Prior-fix preservation

The frozen packet contains 217 methods across 25 historical suites. Every harness matches its original `15e53a1287db8943203a0333402ac1974db674c8` build receipt; immutable copies execute against the binary named by each new receipt. These methods preserve prior repairs and do not add findings to the 53-finding scope or support a performance claim.

Qualified source `5995fb96fa85100d6d76c594a82c5529d9885154` passes all **217 methods**, with zero skips, failures or invalid counts. Its immutable debug binary is SHA-256 `4fabb69ae02f95ff28b78c353601f698a09ac2b0832b190e3abf4ffe93568ee4`. Binary and all 25 harness hashes match before and after execution. The receipt binds the root's clean debug-build receipt, exact Git tree, commands and all 217 compressed log hashes. The earlier merged `13f520364b68d15f0f7ebdf998ae351fc9067535` build also passed this identical packet; its evidence remains intact.

Candidate5 passed 216 methods and failed one. The unchanged `lld_separate_code_pads_the_file_after_the_code_under_a_script` method passed against the immutable `5a14812f26` baseline: candidate5 introduced a real regression for explicit code separation. Both merged binaries pass that unchanged method. Candidate5's receipt and complete compressed transcripts are retained as rejected evidence.
