# Bald's Rayon-core patch

This directory vendors `rayon-core` 1.13.0 under its upstream MIT/Apache-2.0
licenses. The default worker wait policy retains the upstream 32-round idle
search through 32 workers. Wider pools use a separate 256-round search loop
before entering the same condition-variable sleep protocol.

Bald runs many short dependent parallel phases. On a 96-thread pool the
upstream window repeatedly parked workers just before the next phase published
work. The longer wide-only window reduced fixed-96 cold links by roughly 17%
on W8, 21% on W10, and 27% on the dense-archive workload, while the preserved
narrow path was neutral in a 200-pair 24-thread gate.

`ThreadPoolBuilder::short_idle_search(true)` opts pools through 32 workers into
a separate four-round search loop. Wasm archive pools select this policy to
reduce empty searches during serial intervals; wider pools keep their original
256-round window. The builder default preserves the existing policy. All three
paths use the same latch, sleep-announcement and wakeup protocol.

Keep separately dispatched loops when updating Rayon: a pool-width branch
inside `Sleep::no_work_found` measured about 1% slower at normal widths even
after retraining PGO. The new policy also chooses its loop outside that path.

Partial wakeups after a jobs-counter change must return to the selected policy's
sleep-announcement threshold (4, 32 or 256), not always the upstream threshold.
Otherwise the short path skips renewal of its dummy jobs counter and can keep
searching until another job or latch completion, while the wide path repeats
224 unnecessary ready rounds. The sleep helper carries the caller's threshold;
deterministic tests cover publication between the sleepy announcement and sleep
registration for each policy, alongside the threaded wakeup tests.
