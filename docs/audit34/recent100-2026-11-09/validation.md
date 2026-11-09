# Most recent 100 confirmed failures — 2026-11-09

The baseline is latest main `37a1fd8053c9`. The selection contains exactly
100 findings that fail against that untouched revision, ranked by first-report
recency. SCRIPTDYN-14/15 and SYMVAL-11 already pass and are excluded.

[selection.json](selection.json) records every selected ID, test method and
first-report commit. [baseline.json](baseline.json) and
[baseline-logs.tar.gz](baseline-logs.tar.gz) preserve the actual failure evidence.
Repairs and final correctness/performance qualification are in progress.
