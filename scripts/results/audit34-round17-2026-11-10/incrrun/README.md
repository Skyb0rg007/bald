> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Incremental runtime regressions

The preserved `bb60f0066a` executable reproduces all six reports on executable
tmpfs (`TMPDIR=/dev/shm`), with genuine re-placement in the failure cases.
The original etext fixture initially declined for unrelated pinned alignment;
standard `-ffunction-sections -fdata-sections` exposes its real defect on
both PIE and non-PIE. `sectioned-etext-before.log` records actual patched
`in-text=0` versus cold `in-text=1`. The checked-in regression uses those
flags and checks the final targeted fallback reason.

`strengthened-before.log` runs the six stronger bug checks plus a positive
control: all six fail before the fixes; the safe replacement control passes.
The ownership fixture checks that the initial donation patches and that an
unrelated later edit also patches, before checking the donor/receiver edit.
No overlayfs fallback is counted as a successful patch.

Repairs are targeted admission proofs: newly defined unresolved weak names,
old IFUNC effects, the missing `__etext` alias, newly required DSO exports,
and visibility-induced exports rebuild when their old bindings cannot be
preserved. A persisted rare ownership-transfer flag gates the saved-range
proof for later donation histories; ordinary patches do not build or sort
that range index. The first donation and nonoverlapping edits remain allowed.
State format 10 rejects older ambiguous placement records and safely combines the independently added upstream dynamic-export state.

The state codec unit test passes. Final runtime validation is performed by
the root agent against its fresh unified binary; see the central audit log.


The first combined candidate passed six of seven methods, but the exported
IFUNC case still trapped. Its canonical symbol is FUNC in both output symbol
tables, so a symbol-type guard was insufficient. The correction builds a
sorted IRELATIVE-resolver index within the image's existing cached relocation
decode and rejects edits whose old executable ranges own a resolver. It
also recognizes static IPLT records without a dynamic symbol table. An
unchanged resolver owner does not reject other objects' edits: the eighth
runtime control explicitly retains a real replacement, and the focused
image unit suite passes all five tests. The initial combined failure is
retained in `first-cohort-candidate.log`.


The corrected combined candidate passes all eight runtime methods on
executable tmpfs, including both safe controls. Seven existing replacement
neighbors also pass with actual patch-route assertions. These pre-exports-
merge results and exact stripped executable identity are retained separately.
A later upstream export-table merge combines dynamic-table placement with
ownership history; the combined codec uses format 10, with a passing roundtrip
that exercises both fields and rejects previous-format bytes. Final merged
runtime requalification belongs to the root's complete run.
