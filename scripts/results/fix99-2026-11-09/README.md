# Ninety-nine selected failing regressions

Work in progress. The scope is the 99 methods reproduced failing at main `0d6ae9922b`; `selection.json` and `baseline.json` preserve their source hashes, executable hashes, and original failure output. Ninety-two cases invoke a separate linker, while seven link the library under test directly and need their harnesses rebuilt against repaired code.

The first completed batch repairs five PE resource cases. All 11 resource audit methods and 33 package tests pass; scoped Clippy and the source-size limits pass. The original resource audit test source is unchanged.

Independent GNU ld 2.44 and LLD 23 checks also identified invalid i686 runtime names in the PE fixtures. Corrected fixture inputs preserve all assertions; three cases already pass the unchanged baseline after that correction. These will be reported as fixture repairs.
