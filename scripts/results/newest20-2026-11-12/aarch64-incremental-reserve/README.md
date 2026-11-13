> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Incremental AArch64 IFUNC reach preservation

`verify.py LABEL BINARY FRESH_DIRECTORY` generates 1,024 distinct IFUNC resolver
slots addressed by small-PIC `LD64_GOTPAGE_LO15` loads, adds 64 KiB of
`.data.rel.ro`, and links with `--incremental`, lazy binding, RELRO and 64 KiB
maximum pages. A second variant also contributes 8 KiB of ordinary input bytes
to `.got`.

Both variants link on protected B5, before the independent incoming protected-room
change. Both reproduce EED's rejection with the precise 15-bit GOT reach error.
Adjacent JSON records bind the commands, input hashes and binary hashes to those
outcomes. Raw archives preserve the generated assembly, objects and available
outputs. These are functional link controls, not runtime/performance claims.

For the corrected candidate, add `--require-room`. The verifier requires successful
links, decodes all 1,024 instructions to prove distinct valid resolver-slot
addresses, and reads the actual 40-byte `BALDROOM` sidecar. The ordinary generated
GOT must retain positive protected capacity below 32 KiB. The hosted-input GOT
must retain a nonzero-address, zero-capacity record, which makes subsequent
protected allocations fail their capacity check and request a full link instead
of falling back to writable patch data. It must not omit the sidecar.

The allocation and recording code use the same capped reserve formula. The cap
accounts for real generated GOT slots, all IFUNC slots, alignment and the worst
within-page GOT offset. Ordinary GOT input bytes disable inferred spare capacity;
other architectures retain the incoming reserve policy. Links without incremental
slack return before scanning output sections.

Protected source `9c296c3575` passes both variants. The generated-GOT case records
20,448 bytes of protected capacity. The hosted-input case records zero capacity
at a nonzero mapped address. `candidate-9c296.json` and its raw archive retain
those actual sidecars and all 1,024-load oracle results.

The published source `b5ea201e87` repeats this check successfully.
[candidate-b5ea.json](candidate-b5ea.json) records its protected binary hash,
commands and results; `candidate-b5ea-raw.tar.gz` retains the raw fixtures and outputs.
Earlier source checkpoints remain separately named.
