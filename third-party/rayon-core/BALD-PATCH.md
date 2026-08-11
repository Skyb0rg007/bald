# Bald's Rayon-core patch

This directory vendors `rayon-core` 1.13.0 under its upstream MIT/Apache-2.0
licenses. The source differs from the crates.io release only in the worker
wait policy used by pools wider than 32 threads:

- the upstream 32-round idle search and its code path remain unchanged for
  pools through 32 workers;
- wider pools dispatch to a duplicate wait loop that searches for 256 rounds
  before entering the condition-variable sleep protocol.

Bald runs many short dependent parallel phases. On a 96-thread pool the
upstream window repeatedly parks workers just before the next phase publishes
work. The longer wide-only window reduced fixed-96 cold links by roughly 17%
on W8, 21% on W10, and 27% on the dense-archive workload, while the preserved
narrow path was neutral in a 200-pair 24-thread gate.

Keep the duplicate narrow/wide loops when updating Rayon: a pool-width branch
inside `Sleep::no_work_found` measured about 1% slower at normal widths even
after retraining PGO.
