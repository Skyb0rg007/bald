# Prior-fix preservation

The frozen packet contains 217 methods across 25 historical suites. Every harness matches its original `15e53a1287db8943203a0333402ac1974db674c8` build receipt; copies execute against the binary named by each new receipt. These methods preserve prior repairs and do not add findings to the 53-finding scope or support a performance claim.

Final round3 optimization source `a3eaa679ba6a50fc8e8d9961c72ed03f95164998` passes all **217 methods**, with zero skips, failures or invalid counts. Its compiled debug binary was SHA-256 `36847a248849f52142b2d99c2f6a8327c4eed0746d9ed96f1a10cb82591141a4` throughout the guarded execution interval. Root held Cargo, source and HEAD writes during execution; binary and all25 harness hashes matched before and after. Root was notified immediately afterward to permit compression/removal of debug CLI hardlinks for disk recovery. The receipt binds exact sourcea3eaa679, the primary54 packet, build log, commands and all217 compressed log hashes. This is a debug functional result, not a ci-test performance measurement.

Earlier source `0094cdb0766c079bc454f45838a5104213a13d52`, qualified `5995fb96fa85100d6d76c594a82c5529d9885154` and merged `13f520364b68d15f0f7ebdf998ae351fc9067535` builds also passed the identical217-method packet; their evidence remains intact.

Candidate5 passed216 methods and failed one. The unchanged `lld_separate_code_pads_the_file_after_the_code_under_a_script` method passed against immutable baseline `5a14812f26`: candidate5 introduced a real regression for explicit code separation. All four later candidates pass that unchanged method. Candidate5's receipt and complete compressed transcripts are retained as rejected evidence.
