> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Prior-fix preservation

The frozen packet contains 217 methods across 25 historical suites. Every harness matches its original `15e53a1287db8943203a0333402ac1974db674c8` build receipt; copies execute against the binary named by each new receipt. These methods preserve prior repairs and do not add findings to the 53-finding scope or independently support a performance claim.

Final source `98aa38cbfe4a5916b5568a486074cf1ef743904f` passes all **217 methods against its actual optimized ci-test artifact**, with zero skips, failures or invalid counts. Binary SHA-256 is `30441108043ff4948790ef48de32f2eec7fbcc4a05ce2fbcf866f92eb771d707`. Rust1.99, defaultfeatures, codegen16, LTOoff and debug0 match the snapshotted candidate build receipt. Binary and all25 harness hashes match before and after execution; the full202 changed-production-input guard matches at capture. The optimized receipt binds the exact source/tree, build settings and commands, harnesses and all217 compressed log hashes.

Earlier debug sources `a3eaa679ba6a50fc8e8d9961c72ed03f95164998`, `0094cdb0766c079bc454f45838a5104213a13d52`, `5995fb96fa85100d6d76c594a82c5529d9885154` and `13f520364b68d15f0f7ebdf998ae351fc9067535` also passed the identical217-method packet. Their evidence remains intact; mutable debug paths were guaranteed only during their explicitly guarded execution intervals.

Candidate5 passed216 methods and failed one. The unchanged `lld_separate_code_pads_the_file_after_the_code_under_a_script` method passed against immutable baseline `5a14812f26`: candidate5 introduced a real regression for explicit code separation. All later candidates pass that unchanged method. Candidate5's receipt and complete compressed transcripts are retained as rejected evidence.
