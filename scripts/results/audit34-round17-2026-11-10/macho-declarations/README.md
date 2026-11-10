# Mach-O dead import declaration policy

The frozen pre-repair `/dev/shm/round17-cohort-candidate` reproduces six cached
load-command errors: dead strong addition, dead weak addition, and flat-
namespace removal of the last dead weak declaration, each on arm64 and x86_64.
All six take real `patch-link` routes on executable tmpfs. Cold bald and intact
ld64.lld 23.1.1 agree on every expected load command in these cases.

`verify-patches.py` accepts a candidate path and `--expect-fixed`; its temporary
SDK and cached images are placed in `/dev/shm`. It requires the round16 tool
environment and the pinned LLD23 flavor link. This is Mach-O load-command and
incremental-route verification on Linux; no Darwin execution is claimed.

The repair keeps source declaration weakness before dead stripping during the
existing changed-object symbol walk, then uses the declaration facts for load
policy and subsequent incremental state. Flat binds resolve retained cached
references as one provider batch. The existing two-level fallback for removing
an entire dead-only library namespace remains; it is not a general fallback for
weak declarations or flat images.
