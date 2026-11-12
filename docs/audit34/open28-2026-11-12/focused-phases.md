Focused coverage uses three real Cargo compilation phases to limit the number of generated test executables retained at once. The full selected package union, features and ci-test profile stay identical in every invocation. Only the target selector changes:

| Phase | Cargo selector | Planned targets at source52c8 |
| --- | --- | ---: |
| Libraries | `--lib` | 749 |
| Integration tests | literal argv `--test '*'` | 533 |
| Binaries | `--bins` | 5 |

All753selected packages remain in every command, including the four packages with no library. Metadata declares no test=false library, binary or integration target in this union. Actual acceptance requires Cargo's emitted test artifact set to equal each phase's declared target set; a selector mismatch or missing target closes the gate.

Each phase compiles, records the complete actual Cargo JSON/build-finished stream, then runs each exact emitted test executable once. Before the next phase compiles, every phase executable is hashed and removed only after confirming its exact emitted identity, unprotected status and absence of active users. Private CLI binaries and canonical harnesses remain protected by hash/stat guards. Source and protected identities are checked around every phase and target.

The raw report contains three separate compile commands and three separate build-finished records. It contains no synthesized all-tests command or fictitious combined Cargo invocation. All1287targets, the independent ABI test and custom28JSON-case program retain their full coverage; only target execution order and executable retention change. Empty/ignored targets remain disclosed. The nested locale test counts its outer summary once, and the harness=false program records its real JSON assertions without inventing a libtest count.

Earlier single-phase failed reports and their recipe snapshots are preserved under `focused-single-phase-history` and the retained-attempt evidence. They receive no acceptance credit for the final phased run.
