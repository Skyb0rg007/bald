# Final Mach-O and PE replay

Final debug candidate `13f520364b` (`4f092c327449…`) passes all 22 supplementary PE comparisons against the unchanged LLD23 expectations: 16 CRT diagnostic cases and six mixed import-thunk cases. The current Mach-O deployment and chain harnesses pass 2 and 16 tests respectively.

A fresh tagged-pointer fixture passes actual LLD23 and the candidate: legacy arm64 chains use format 2 and decode to each image’s own `_main` virtual address with tag `0xab` preserved.

A standalone probe using the current built encoder verifies all 196,608 bind slots across 65,535, 65,536 and 65,537 imports. Legacy arm64e format 1 remains valid through exactly 65,536 imports; the next count selects format 12. LLD23 rejects forced arm64e chains, so this boundary check is internal encoding evidence, without an external loader claim.

[Receipt](final-macho-pe-replay.json) records binary, harness, input and archive hashes. [Reproduction archive](final-macho-pe-replay.tar.gz) preserves probe sources, encoded images and logs. This is functional evidence; it makes no performance claim.
