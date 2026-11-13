> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Retained relocation and ARM unwind references

Before repairs, the current debug main binary links the merge fixture to the correct runtime bytes but produces five invalid retained relocation records. GNU ld 2.44 and LLD 23 produce five correct records and the same runtime output. `merge-baseline-reference.json` records all field/record equations.

GNU ld 2.44 and LLD 23 link the ARM unwind fixture and exit 7; bald rejects the discarded code association. The change drops ARM exception indexes together with their described code. Other explicitly placed SHF_LINK_ORDER metadata retains its existing diagnostic behavior. `linkorder-error-preservation.json` records the LLD rejection control and the pre-existing GNU neighbor difference.

Source files and scripts are retained under `arm/`, `merge/`, and `linkorder-control/`. Assemble with LLVM MC (`-filetype=obj -triple armv7a-linux-gnueabihf` or `x86_64-linux-gnu`), then follow the JSON argv. No candidate execution is claimed by these baseline/reference receipts.

The merge fix consults existing fragment output IDs only after retained relocations are requested and a symbol table is emitted. It adds one section-indexed bitmap only in that LLD path; ordinary links and GNU links allocate no such bitmap. No per-symbol/per-section persistent metadata grows.
