# Prior-fix preservation

The frozen packet contains 217 methods across 25 historical suites. Every harness matches its original `15e53a1287db8943203a0333402ac1974db674c8` build receipt; immutable copies execute against the binary named by each new receipt. These methods preserve prior repairs and do not add findings to the 53-finding scope or support a performance claim.

Candidate5 passed 216 methods and failed one, with zero skips or invalid counts. The unchanged `lld_separate_code_pads_the_file_after_the_code_under_a_script` method passed against the immutable `5a14812f26` baseline: candidate5 introduced a real regression for explicit code separation. Its receipt and complete compressed transcripts are retained as rejected evidence. A final merged candidate must pass the same packet before qualification.
