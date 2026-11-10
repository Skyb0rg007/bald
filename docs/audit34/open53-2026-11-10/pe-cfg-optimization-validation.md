# PE CFG optimization validation

The `0094cdb076` debug build (`c295792a189f…`) passes all 22 existing PE reference comparisons and four new comparisons against actual LLD23.

The new cases preserve unaligned roots in non-executable `.rdata` and `.data`, raise a misaligned executable entry to 16 bytes, and verify that two COMDAT functions actually fold to one aligned address when a data relocation names the folded-away function. The previous optimized build passes the same cases.

The optimization skips placement root resolution only when every retained executable chunk already has the required alignment. Import-thunk classification continues to resolve all needed roots and unresolved names. Temporary name maps borrow their keys.

[Receipt](pe-cfg-optimization-validation.json) records binary guards, source and input hashes, decoded output addresses, and the verified [reproduction archive](pe-cfg-optimization-validation.tar.gz). Prior Mach-O evidence remains labeled as a pre-optimization replay; no Mach-O production sources changed.

These are functional checks. Acceptance still requires the original exact-byte PE control and all 43 unchanged performance comparisons.
