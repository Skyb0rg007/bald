# Intermediate merged-source scout

This source (`5d88305c288a`) was superseded before final qualification.
The debug scout passed all selected100 and30 additional preservation cases;
its archived-PE case hit the300-second allowance without an assertion failure.
That exact case then passed the optimized candidate under the existing
600-second allowance, as did the next archive-COMMON case. Root stopped the
remaining intermediate work before rebuilding old test artifact paths.

The captured prior36 packet passes and verifies all395 frozen methods.
An initial `--nocapture` transcript also passes395 actual methods, but its
PASS-line parser misses six interleaved output lines. The corrected captured
replay and original transcript are both retained; assertions are unchanged.

Early FIXREGRESS6 probes expose known upstream neighbour gaps in the original
DSO repairs. These are not new merge collateral. Root chose to finish
FIXREGRESS6-02/-03/-04 before the next final freeze. They are outside the
selected100 and are not claimed passing here.

[validation.json](validation.json) records exact partial counts, source hashes,
interruption boundaries and checks. [functional-logs.tar.gz](functional-logs.tar.gz)
preserves raw logs, unmodified source guards, TLS/reference supplements and
explicit process-stop receipts. No final merged-source or performance
acceptance claim is made. Historical f1 records remain unchanged.
