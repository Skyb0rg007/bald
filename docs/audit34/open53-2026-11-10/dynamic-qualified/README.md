> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Qualified dynamic compatibility replay

The exact `5995fb96fa85` debug binary passed the declared dynamic preservation checks. Its SHA-256 is `4fabb69ae02f95ff28b78c353601f698a09ac2b0832b190e3abf4ffe93568ee4`.

- i386: **51/56 reference comparisons**, including **28/28 LLD**; all 60 QEMU address comparisons returned42. The ten GNU non-PIE PC32 cases improve from baseline. Five GNU protected-PIE accepted-link differences remain exactly as on baseline and are explicitly listed.
- TLS diagnostics: **15/19 GNU status comparisons**. Ten native mismatch boundaries reject correctly; five valid IR/NOTYPE cases link and print `363 363`. Four IR cases involving typed native references or a NOTYPE DSO differ from GNU and reject on baseline, candidate5 before the merge, and the qualified binary. They are retained pre-existing differences outside the frozen53 findings.
- PPC64 aliases: **4/4 checks**. GNU calls the local entry+8 and LLD calls the global entry+0. LLD alias metadata matches reference; the documented GNU alias metadata difference remains unchanged from baseline.

[The receipt](receipt.json) binds the source commit, binary, fixtures, original result transcripts, replay scripts and compressed logs. This is a compatibility check, with no performance claim.
