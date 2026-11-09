# Accepted performance qualification

All **38 original controls passed** on exact integrated source
`15e53a1287db8943203a0333402ac1974db674c8`, with **228 fresh instrumented links**.
The largest paired median instruction increase is **+0.984469%**, below the
unchanged strict1% budget. Two supplemental archive workloads also passed;
the five repeated diagnostic controls do not add distinct workloads. This
qualifies **40 distinct workloads** against the untouched37a baseline.

All230 original input hashes and all38 workload/argument/oracle specifications
remain unchanged. The complete237-path production set and every digest
matched qualified Git/main/isolated-tree at the start and end. Thirty-two
controls retain exact bytes; six intentional differences pass their original
independent reference oracles. Four negative source-guard checks and the
cross-version cache-upgrade proof pass.

Read the [complete accepted report and control table](integration/performance.md),
[full counters](performance.json), [candidate receipt](candidate-build-receipt.json),
[baseline receipt](baseline-build-receipt.json), [plan](performance-plan.json),
and [cache proof](cross-version-cache-proof.json). The candidate binary SHA-256
is `22dcc179757322cdb555d2b3a32dcd65840c1c0982696b1ba6a5070b59804f16`;
the baseline SHA-256 is
`fe99a54f923554f4a85df2e4a36d66fa8eb08301663a296cf69816fd8966c245`.

[Original f1e acceptance](historical-f1e59/performance.md) and subsequent
[integration rejection history](integration/README.md) remain preserved.
No rejected or diagnostic counter was reused in the final full run. These
are targeted optimized instruction controls; full scorecard, shipping ThinLTO
and hardware elapsed-time parity are outside the qualification.
