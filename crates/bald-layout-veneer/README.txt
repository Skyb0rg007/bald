aarch64 range-extension thunks (veneers).

A CALL26/JUMP26 branch reaches only ±128 MB. When a call's target lands
farther away, the linker inserts a *veneer* — a short
`adrp x16, target; add x16, x16, #:lo12:target; br x16` stub near the call
— and redirects the branch to it. The stub itself reaches anywhere in
±4 GB, so one hop suffices.

Thunks are planned with a forward linear scan. For each executable output
section, a batch of call sites is followed by a thunk group at an input
section boundary. Calls whose final direct destination is not known yet
(including calls to another output section) pessimistically reserve an
entry in that group. Because a group is inserted after every call in its
batch, its growth cannot invalidate a decision already made by the scan.
After the resulting layout is known, an exact scan drops entries that are
no longer needed and layout is recomputed once. This grow-then-shrink
scheme avoids the traditional whole-layout fixed point.

In a BTI image, a veneer whose target lacks a landing pad goes through a
pad placed before the target's input section (`bald-veneer-pads`). Pads
are planned before the scan, so it sees their final sizes, and shrink
with the thunk groups.
