# Superseded pre-final source

Source `7ae214d72d5b` passes all100 selected debug regressions, with the
source-specific unit, strict Clippy, formatting, governance, GNU-header and
TLS/reference receipts retained here. A subsequently confirmed SYMRUN-04
runtime case exposed the paired DTPOFF counterpart of selected TLSLAYOUT-04.
Root required that completion before a new final freeze.

These passes remain historical evidence for this exact source; **no final
merged-source or performance acceptance is claimed**. The selected count
remains100. Historical f1 and the earlier5d records remain unchanged.

[validation.json](validation.json) retains the debug packet and check
boundaries. [functional-logs.tar.gz](functional-logs.tar.gz) preserves all100
per-method logs, source-specific runtime/reference supplements, build/check
receipts and the QEMU wrapper. [functional-evidence.json](functional-evidence.json)
records every file hash. The wrapper redirects the test helper sysroot to the
installed QEMU/glibc toolchain and does not modify linker outputs.
