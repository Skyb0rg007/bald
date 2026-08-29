# Workload-routing experiments

This directory contains the **small, reviewable control plane** for routing
experiments. It must not contain cloned corpora, compiler outputs, raw timing
runs, or packed datasets.

## Broad application corpus

Production routing checks use the external captured-application corpus, not
just the small scorecard. The current durable corpus contains 144 final links
from 133 projects across 15 capture populations (135 non-LTO and nine full-LTO
links). Keep those machine-local population paths in a one-path-per-line file;
blank lines and `#` comments are allowed. The entire population can then be
selected without copying a long list of arguments:

```sh
python3 scripts/bench-captured-apps.py \
  --capture-root-list /home/user/reference/bald-captured-apps/capture-roots.txt \
  --linker-a /path/to/control-driver \
  --linker-b /path/to/candidate-driver \
  --name-a control --name-b candidate --runs 9 \
  --json /path/to/report.json
```

Adding applications is useful when they add a missing workload stratum. It is
not permission to retune thresholds against the opened corpus: routing changes
still need repository-level train/validation separation and a frozen holdout
protocol. Cross-machine validation remains a separate evidence gap.

The first completed two-stage pilot and its then-current no-ship conclusion
are in [`PILOT-2026-08-08.md`](PILOT-2026-08-08.md). The follow-up large-link
wave establishes useful wider bands and records the next executor experiment
in [`LARGE-WAVE-2026-08-08.md`](LARGE-WAVE-2026-08-08.md).
The completed fresh/prewarmed/precreated executor comparison and its decision
to validate a cheap pre-expansion `{8, 12}` router are in
[`LIFECYCLE-2026-08-08.md`](LIFECYCLE-2026-08-08.md).
The rule, unseen repositories, loss, and pass/fail criteria were frozen before
holdout collection in
[`HOLDOUT-PLAN-2026-08-08.md`](HOLDOUT-PLAN-2026-08-08.md).
The completed CMake/bat validation and its passing within-router gate are in
[`HOLDOUT-RESULT-2026-08-08.md`](HOLDOUT-RESULT-2026-08-08.md).
The later production-baseline gate, conservative default policy, and final
measurements are in
[`DEFAULT-ROUTER-2026-08-08.md`](DEFAULT-ROUTER-2026-08-08.md).
The next untouched production-policy validation is frozen before capture in
[`GIT-HOLDOUT-PLAN-2026-08-09.md`](GIT-HOLDOUT-PLAN-2026-08-09.md).
Its completed failing result and the newly exposed archive-estimation gap are
in [`GIT-HOLDOUT-RESULT-2026-08-09.md`](GIT-HOLDOUT-RESULT-2026-08-09.md).
The follow-up counterfactual rejects naive head/tail sampling in
[`ESTIMATOR-AUDIT-2026-08-09.md`](ESTIMATOR-AUDIT-2026-08-09.md).
The bounded endpoint-sample candidate and its untouched Nginx validation are
frozen in
[`ARCHIVE-RESCUE-HOLDOUT-PLAN-2026-08-09.md`](ARCHIVE-RESCUE-HOLDOUT-PLAN-2026-08-09.md).
Its passing result, including the important Nginx fallback rather than a
forced-route false positive, is in
[`ARCHIVE-RESCUE-HOLDOUT-RESULT-2026-08-09.md`](ARCHIVE-RESCUE-HOLDOUT-RESULT-2026-08-09.md).
The implemented rule and its complete correctness, PGO, instruction-count,
production-link, and regression-corpus gates are recorded in
[`ARCHIVE-RESCUE-IMPLEMENTATION-2026-08-09.md`](ARCHIVE-RESCUE-IMPLEMENTATION-2026-08-09.md).
The attempted next production-policy check was frozen before source inspection
in [`BUSYBOX-HOLDOUT-PLAN-2026-08-09.md`](BUSYBOX-HOLDOUT-PLAN-2026-08-09.md),
but its unmodified default build is incompatible with this host's current
Linux UAPI headers. The no-verdict result is recorded in
[`BUSYBOX-HOLDOUT-RESULT-2026-08-09.md`](BUSYBOX-HOLDOUT-RESULT-2026-08-09.md).
Its untouched replacement is frozen before source inspection in
[`TOYBOX-HOLDOUT-PLAN-2026-08-09.md`](TOYBOX-HOLDOUT-PLAN-2026-08-09.md).
The completed Toybox result exposes a separate count-based single-pool sizing
miss and is recorded in
[`TOYBOX-HOLDOUT-RESULT-2026-08-09.md`](TOYBOX-HOLDOUT-RESULT-2026-08-09.md).
The resulting byte-light fallback candidate and its untouched rsync protocol
are frozen before source inspection in
[`RSYNC-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md`](RSYNC-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md).
The successful capture does not exercise a changed automatic width, so its
frozen no-verdict result is recorded in
[`RSYNC-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md`](RSYNC-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md).
Its untouched replacement, a frozen size-optimized terminal Vim build, is
specified before source inspection in
[`VIM-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md`](VIM-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md).
It also leaves the automatic width unchanged, while exposing a preliminary
four-worker signal for offline study; the no-verdict result is in
[`VIM-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md`](VIM-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md).
The next untouched candidate boundary is frozen before source inspection in
[`NEOMUTT-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md`](NEOMUTT-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md).
The candidate selects NeoMutt's correct four-worker width but fails the frozen
end-to-end regression gate; the result and next audit direction are in
[`NEOMUTT-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md`](NEOMUTT-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md).
The subsequent paired-control diagnosis, restored candidate, exact-profile
regression checks, and strengthened production sweep are recorded in
[`SINGLE-POOL-FOLLOWUP-2026-08-09.md`](SINGLE-POOL-FOLLOWUP-2026-08-09.md).
The next untouched repository and paired acceptance boundary are frozen before
source collection in
[`TMUX-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md`](TMUX-SINGLE-POOL-HOLDOUT-PLAN-2026-08-09.md).
The eligible 159-input link changes from nine workers to the four-worker
oracle and passes both 101-pair sessions; the completed result is in
[`TMUX-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md`](TMUX-SINGLE-POOL-HOLDOUT-RESULT-2026-08-09.md).
The subsequent 2/4/8/12-CPU affinity matrix, small-host panic regression,
override audit, and definition of the router's completed scope are in
[`AFFINITY-MATRIX-2026-08-09.md`](AFFINITY-MATRIX-2026-08-09.md).
The follow-up matched audit of already-free semantic fields, its no-ship
decision, and the newly exposed byte-light moderate-fan-in miss are in
[`SEMANTIC-FIELDS-AUDIT-2026-08-09.md`](SEMANTIC-FIELDS-AUDIT-2026-08-09.md).
The exact count-only correction and its next untouched Rust debug validation
are frozen before upstream query or source inspection in
[`MODERATE-BYTE-LIGHT-HOLDOUT-PLAN-2026-08-09.md`](MODERATE-BYTE-LIGHT-HOLDOUT-PLAN-2026-08-09.md).
The resulting eza link rejects eligibility because its four-worker candidate
is far from the oracle; the no-verdict result and candidate rejection are in
[`MODERATE-BYTE-LIGHT-HOLDOUT-RESULT-2026-08-09.md`](MODERATE-BYTE-LIGHT-HOLDOUT-RESULT-2026-08-09.md).
The resulting conservative 16-MiB split and its new untouched fd validation
are frozen before upstream query or source inspection in
[`MODERATE-SUB16-HOLDOUT-PLAN-2026-08-09.md`](MODERATE-SUB16-HOLDOUT-PLAN-2026-08-09.md).
fd is byte-large, so it cannot test that split; the no-verdict result, retained
corpus census, and candidate rejection are in
[`MODERATE-SUB16-HOLDOUT-RESULT-2026-08-09.md`](MODERATE-SUB16-HOLDOUT-RESULT-2026-08-09.md).
The next threshold study freezes a ten-project batch, training/validation
split, full-host topology audit, and anti-overfitting constraints before tag
or source lookup in
[`BOUNDARY-CALIBRATION-PLAN-2026-08-09.md`](BOUNDARY-CALIBRATION-PLAN-2026-08-09.md).
Its fitted dense-link candidate, source and binary identities, training gates,
and still-sealed four-project validation protocol are frozen in
[`BOUNDARY-CANDIDATE-2026-08-09.md`](BOUNDARY-CANDIDATE-2026-08-09.md).
All three available sealed links already use the historical wide route and
curl's frozen configure command is unavailable, so the required two changed
repositories do not exist. The no-verdict result and restored production
policy are recorded in
[`BOUNDARY-VALIDATION-RESULT-2026-08-09.md`](BOUNDARY-VALIDATION-RESULT-2026-08-09.md).
The follow-up systematic C++ grid, larger predeclared real-project population,
training/validation split, and anti-overfitting rules are frozen before any
new data collection in
[`DENSITY-DATA-PLAN-2026-08-09.md`](DENSITY-DATA-PLAN-2026-08-09.md).
The fitted two-leaf single-pool candidate, source and binary identities,
training evidence, retained regressions, and still-sealed validation protocol
are frozen in
[`DENSITY-CANDIDATE-2026-08-09.md`](DENSITY-CANDIDATE-2026-08-09.md).
Three sealed projects change action and all six 101-pair sessions pass; the
completed result, installed validation dependencies, and final regression
gates are in
[`DENSITY-VALIDATION-RESULT-2026-08-09.md`](DENSITY-VALIDATION-RESULT-2026-08-09.md).

## Default automatic policy

Normal ELF links now route automatically; no environment variable or linker
flag is required. When neither `--threads` nor `RAYON_NUM_THREADS` specifies a
width, the pre-expansion estimate selects. Worker widths are capped by
available capacity, and two-stage actions require capacity for twelve workers:

```text
300 <= command inputs < 500 and estimated bytes >= 24 MiB
                                                     =>  single 12
estimated bytes >= 24 MiB and command inputs >= 16  =>  bootstrap 4, post 12
300 <= command inputs < 500                         =>  bootstrap 4, post 8
otherwise, dense first 32 and raw head+tail >= 24 MiB
                                                     =>  bootstrap 4, post 12
otherwise                                           =>  established single pool
```

When the two-stage table and archive rescue both decline, the automatic
single-pool fallback applies these corrections before its established
one-worker-per-16-input baseline:

```text
command inputs == 2, both direct, estimated bytes < 4 MiB
                                                     =>  2 workers
estimated bytes >= 8 MiB                            =>  physical-core width
command inputs < 300 and estimated bytes < 4 MiB   =>  4 workers
command inputs >= 512 and bytes/input < 4 KiB      =>  cap at 8 workers
otherwise                                           =>  established width
```

The exact-two correction is independently validated across fresh archive and
direct-object links, with count, spelling, language, and byte-boundary
restraints, in
[`TWO-DIRECT-INACTIVE-NEUTRAL-RESULT-2026-08-10.md`](TWO-DIRECT-INACTIVE-NEUTRAL-RESULT-2026-08-10.md).
The sub-300 correction is independently validated by the tmux holdout; the
high-count density correction produces the large W1 improvement while
retaining denser mold links. Hosts with fewer workers use their available
capacity. Explicit overrides continue to bypass all automatic sizing.

The byte-large moderate single-pool leaf avoids constructing and idling a
separate four-worker expansion pool when the same link class consistently
benefits from one executor. It is independently validated by LSD, Bandwhich,
and Watchexec. The byte-light band retains its established `4 -> 8` lifecycle.
Five opened real projects and 23 of 24 generated boundary sessions favor a
single eight-worker pool. The fifth real project is the corrected 469-input
stress-ng capture: its two 101-pair candidate/control ratios are 0.963 and
0.985, with an equal-session mean of 0.974. A frozen eight-project validation
batch still produced only one changed link, below its required minimum of two.
That is useful training evidence, not an independent verdict. Git remains
below the count edge and retains the archive-rescue `4 -> 12` route.

The proposed lower single-eight leaf was tested in an independently frozen
extension and removed after Fastmod failed its per-project gate. The protocol
and eligibility freeze are in
[`SINGLE8-EXTENSION-PLAN-2026-08-09.md`](SINGLE8-EXTENSION-PLAN-2026-08-09.md),
and the completed data, clean-build correction, and removal verdict are in
[`SINGLE8-EXTENSION-RESULT-2026-08-09.md`](SINGLE8-EXTENSION-RESULT-2026-08-09.md).
The next targeted coverage extension for the moderate `4 -> 8` and
high-count ultra-tiny leaves freezes its generated axes, fresh-project split,
and evidence discipline before collection in
[`DECISION-TREE-DATA-PLAN-2026-08-09.md`](DECISION-TREE-DATA-PLAN-2026-08-09.md).
Its fitted lifecycle-only single-eight candidate and still-sealed validation
protocol are frozen in
[`MODERATE-SINGLE8-CANDIDATE-2026-08-10.md`](MODERATE-SINGLE8-CANDIDATE-2026-08-10.md).
The completed batch, one eligible link, no-verdict outcome, restored policy,
and next-data requirement are recorded in
[`MODERATE-SINGLE8-RESULT-2026-08-10.md`](MODERATE-SINGLE8-RESULT-2026-08-10.md).
The unchanged candidate's larger second validation population is frozen before
any upstream query or source collection in
[`MODERATE-SINGLE8-SECOND-VALIDATION-PLAN-2026-08-10.md`](MODERATE-SINGLE8-SECOND-VALIDATION-PLAN-2026-08-10.md).
Its 33-project collection, one changed xsv link, additional restraint census,
replay-harness correction, and no-verdict outcome are recorded in
[`MODERATE-SINGLE8-SECOND-VALIDATION-RESULT-2026-08-10.md`](MODERATE-SINGLE8-SECOND-VALIDATION-RESULT-2026-08-10.md).
The next attempt prospectively freezes an ordered C/C++ population and stops
only after accumulating two timing-unopened matches in
[`MODERATE-SINGLE8-CUMULATIVE-VALIDATION-PLAN-2026-08-10.md`](MODERATE-SINGLE8-CUMULATIVE-VALIDATION-PLAN-2026-08-10.md).
The completed 41-project collection finds no correctness-clean target link,
records the C/C++ final-link fan-in distribution, fixes thin-archive capture,
and retains the production route with no timing verdict in
[`MODERATE-SINGLE8-CUMULATIVE-VALIDATION-RESULT-2026-08-10.md`](MODERATE-SINGLE8-CUMULATIVE-VALIDATION-RESULT-2026-08-10.md).
The stress-ng correctness failure exposed by that collection is diagnosed and
fixed, with exact-capture replay and regression evidence, in
[`STRESS-NG-CORRECTNESS-FOLLOWUP-2026-08-10.md`](STRESS-NG-CORRECTNESS-FOLLOWUP-2026-08-10.md).
The later GCC LTO descriptor and plugin-ABI fixes, exact Redis/Valkey/iotop-c
low-limit replays, and corrected stress-ng routing sessions are recorded in
[`LTO-AND-STRESS-NG-FOLLOWUP-2026-08-10.md`](LTO-AND-STRESS-NG-FOLLOWUP-2026-08-10.md).
The next policy-changing attempt targets a prospectively cumulative population
of medium-dependency Rust CLI links and freezes its stop rule, paired sessions,
acceptance limits, and final gates before upstream revision lookup in
[`MODERATE-SINGLE8-TARGETED-VALIDATION-PLAN-2026-08-10.md`](MODERATE-SINGLE8-TARGETED-VALIDATION-PLAN-2026-08-10.md).
The completed 30-project screen finds one eligible cargo-insta link, below its
required minimum of two; no timings are opened and production remains
`4 -> 8`. The full restraint census, unavailable rows, two separate
correctness findings, and installed package are recorded in
[`MODERATE-SINGLE8-TARGETED-VALIDATION-RESULT-2026-08-10.md`](MODERATE-SINGLE8-TARGETED-VALIDATION-RESULT-2026-08-10.md).
The screen's sccache replay and Jujutsu mixed-alignment merge-constant fix are
followed through with exact captures and a focused regression in
[`RUST-MERGE-ALIGNMENT-FOLLOWUP-2026-08-10.md`](RUST-MERGE-ALIGNMENT-FOLLOWUP-2026-08-10.md).
The next attempt replaces another generic project draw with a prospectively
ordered cargo-subcommand population and a frozen source-only pre-build proxy
in
[`CARGO-SUBCOMMAND-CUMULATIVE-VALIDATION-PLAN-2026-08-10.md`](CARGO-SUBCOMMAND-CUMULATIVE-VALIDATION-PLAN-2026-08-10.md).
The completed rank-40 screen builds only three proxy survivors and finds one
eligible cargo-public-api link, below the frozen minimum; its no-timing result
and full proxy census are in
[`CARGO-SUBCOMMAND-CUMULATIVE-VALIDATION-RESULT-2026-08-10.md`](CARGO-SUBCOMMAND-CUMULATIVE-VALIDATION-RESULT-2026-08-10.md).
The next protocol fixes that timing-unopened cargo-public-api link as one
anchor and prospectively searches a different Rust library-test profile for
the missing independent match in
[`RUST-LIB-TEST-ANCHOR-PLAN-2026-08-10.md`](RUST-LIB-TEST-ANCHOR-PLAN-2026-08-10.md).
That source-only screen performs no builds because 17 repositories lack root
lockfiles and the remaining three exceed its CLI-derived source cap; the
no-verdict census is in
[`RUST-LIB-TEST-ANCHOR-RESULT-2026-08-10.md`](RUST-LIB-TEST-ANCHOR-RESULT-2026-08-10.md).
The same three fixed lockfile repositories are carried into a no-proxy,
package-specific continuation before any Cargo command or link-shape lookup in
[`RUST-LIB-TEST-FOCUSED-PLAN-2026-08-10.md`](RUST-LIB-TEST-FOCUSED-PLAN-2026-08-10.md).
That continuation produces three correct restraint links but no match, as
recorded in
[`RUST-LIB-TEST-FOCUSED-RESULT-2026-08-10.md`](RUST-LIB-TEST-FOCUSED-RESULT-2026-08-10.md).
Rather than add another generated case, two independent real matches whose
timings remained unopened in separate frozen batches are fixed for one
prospective cross-batch performance test in
[`CROSS-BATCH-SINGLE8-VALIDATION-PLAN-2026-08-10.md`](CROSS-BATCH-SINGLE8-VALIDATION-PLAN-2026-08-10.md).
The first fixed cargo-audit session rejects single 8 on the predeclared oracle
regret gate despite parity with production; the conjunctively futile remaining
sessions stay unopened, and the expanded archive volume exposed as the next
cheap late-routing signal is documented in
[`CROSS-BATCH-SINGLE8-VALIDATION-RESULT-2026-08-10.md`](CROSS-BATCH-SINGLE8-VALIDATION-RESULT-2026-08-10.md).
The resulting post-expansion unit-count hypothesis, exact opened-project
matrix, fixed fresh-pool action, and safeguards are frozen before new timing
in
[`LATE-EXPANSION-ROUTE-TRAINING-PLAN-2026-08-10.md`](LATE-EXPANSION-ROUTE-TRAINING-PLAN-2026-08-10.md).
That fresh-pool matrix passes, but preserving the existing below-threshold
route requires pricing one unused speculative pool; the conservative
prewarmed-placebo check is frozen in
[`LATE-EXPANSION-ADAPTIVE-OVERHEAD-PLAN-2026-08-10.md`](LATE-EXPANSION-ADAPTIVE-OVERHEAD-PLAN-2026-08-10.md).
Both opened-project gates pass. The exact speculative-eight source candidate,
boundary/schema tests, and final opened-project implementation gate are fixed
in
[`LATE-EXPANSION-SOURCE-GATE-PLAN-2026-08-10.md`](LATE-EXPANSION-SOURCE-GATE-PLAN-2026-08-10.md).
Its first session exposes incomplete archived-evaluator build provenance, so
that session is discarded and a same-build, fresh-reference correction is
frozen before replacement timing in
[`LATE-EXPANSION-SOURCE-GATE-CORRECTION-2026-08-10.md`](LATE-EXPANSION-SOURCE-GATE-CORRECTION-2026-08-10.md).
That corrected same-build gate passes on all five opened projects: the exact
candidate averages 0.9185 times the old route and preserves every fresh
old-source output hash. The timing-unopened cargo-public-api anchor, a
prospectively ordered new-project collection, and final two-project timing
gates are frozen in
[`LATE-EXPANSION-SEALED-VALIDATION-PLAN-2026-08-10.md`](LATE-EXPANSION-SEALED-VALIDATION-PLAN-2026-08-10.md).
That ordered population builds and correctly replays five high-expansion
restraint links but finds no second complete target-leaf match. No timing is
opened, the cargo-public-api anchor remains sealed, and the null result is
recorded in
[`LATE-EXPANSION-SEALED-VALIDATION-RESULT-2026-08-10.md`](LATE-EXPANSION-SEALED-VALIDATION-RESULT-2026-08-10.md).
The follow-up generated calibration is explicitly separated from that missing
real-project verdict. Its fixed archive-member complexity, exact 1,023/1,024
boundary cases, five real-shape skeletons, adversarial no-extraction cell, and
paired interpretation rules are frozen in
[`LATE-EXPANSION-GENERATED-CALIBRATION-PLAN-2026-08-10.md`](LATE-EXPANSION-GENERATED-CALIBRATION-PLAN-2026-08-10.md).
The complete 1,008-link calibration preserves correctness but rejects expanded
unit count as a sufficient profitable signal: every generated high-expansion
cell regresses. Its fixed results and the newly exposed, probe-free expanded
byte-density gap are recorded in
[`LATE-EXPANSION-GENERATED-CALIBRATION-RESULT-2026-08-10.md`](LATE-EXPANSION-GENERATED-CALIBRATION-RESULT-2026-08-10.md).
The corrective hypothesis keeps the unit floor but adds a probe-free 128 KiB
expanded-bytes-per-unit guard. Its exact implementation, generated-restraint,
scan-overhead, and real-route-preservation gates are frozen before code changes
in
[`LATE-EXPANSION-DENSITY-GUARD-PLAN-2026-08-10.md`](LATE-EXPANSION-DENSITY-GUARD-PLAN-2026-08-10.md).
Before that implementation, a separately frozen high-density/no-extraction
cell must show that byte density at least amortizes the fresh-pool action when
it cannot predict selected work. Its stop rule is in
[`LATE-EXPANSION-DENSITY-ADVERSARY-PLAN-2026-08-10.md`](LATE-EXPANSION-DENSITY-ADVERSARY-PLAN-2026-08-10.md).
That adversary is correctness-clean but fresh 16 is 9.2% and 12.2% slower
than the old route in its two paired sessions. Density is rejected before
implementation; the result points to selected/live fields at a later boundary
in
[`LATE-EXPANSION-DENSITY-ADVERSARY-RESULT-2026-08-10.md`](LATE-EXPANSION-DENSITY-ADVERSARY-RESULT-2026-08-10.md).
The next candidate moves the decision after extraction and uses at least
`2^20` parsed live relocations as the remaining-work signal. Its three-stage
4/8/16 lifecycle, schema-v5 audit fields, generated restraint gate, and real
route-preservation gate are frozen before implementation in
[`LATE-EXTRACTION-RELOCATION-ROUTE-PLAN-2026-08-10.md`](LATE-EXTRACTION-RELOCATION-ROUTE-PLAN-2026-08-10.md).
The exact committed source, Rust/PGO build, and executable hash are fixed
before candidate preflight or timing in
[`LATE-EXTRACTION-RELOCATION-CANDIDATE-2026-08-10.md`](LATE-EXTRACTION-RELOCATION-CANDIDATE-2026-08-10.md).
All generated and real correctness preflights pass, but the complete 1,134-link
generated matrix rejects the exact implementation on its frozen overhead gate;
the conjunctively futile real timing gate remains unopened. The ratios,
checksums, and next probe-free accumulation question are recorded in
[`LATE-EXTRACTION-RELOCATION-ROUTE-RESULT-2026-08-10.md`](LATE-EXTRACTION-RELOCATION-ROUTE-RESULT-2026-08-10.md).
The replacement keeps the same semantic decision but accumulates total
relocations in the parser loop that already computes every relocation-section
length, reducing the late lookup to one stored scalar per selected object. Its
new-seed sequential gates are frozen before implementation in
[`LATE-EXTRACTION-PARSED-RELOCATION-PLAN-2026-08-10.md`](LATE-EXTRACTION-PARSED-RELOCATION-PLAN-2026-08-10.md).
Its exact committed source, Rust/PGO build, and executable hash are frozen
before execution in
[`LATE-EXTRACTION-PARSED-RELOCATION-CANDIDATE-2026-08-10.md`](LATE-EXTRACTION-PARSED-RELOCATION-CANDIDATE-2026-08-10.md).
All correctness checks pass, but its generated gate still rejects the retained
path: Silicon shape averages 1.0397 times the control, and real timing remains
unopened. The result isolates unnecessary same-pool exit/re-entry as the next
implementation boundary in
[`LATE-EXTRACTION-PARSED-RELOCATION-RESULT-2026-08-10.md`](LATE-EXTRACTION-PARSED-RELOCATION-RESULT-2026-08-10.md).
The final fixed-overhead correction keeps declined links inside their existing
intermediate-pool invocation. Its new-seed sequential gates and explicit
remove-on-failure rule are frozen in
[`LATE-EXTRACTION-RETAINED-POOL-PLAN-2026-08-10.md`](LATE-EXTRACTION-RETAINED-POOL-PLAN-2026-08-10.md).
Its exact committed source, Rust/PGO build, and executable hash are frozen
before execution in
[`LATE-EXTRACTION-RETAINED-POOL-CANDIDATE-2026-08-10.md`](LATE-EXTRACTION-RETAINED-POOL-CANDIDATE-2026-08-10.md).
All correctness checks pass and the larger restraint shapes clear their means,
but three short-link sessions and the boundary-empty mean fail the frozen
generated gate. Real timing remains unopened, and the explicit stop rule
requires removing the late route. The final ratios and verdict are in
[`LATE-EXTRACTION-RETAINED-POOL-RESULT-2026-08-10.md`](LATE-EXTRACTION-RETAINED-POOL-RESULT-2026-08-10.md).
The subsequent complete-build prevalence census finds no observed use of the
tiny adjacent cells and opens only the existing moderate byte-light branch.
Two selected Cargo links repeat 4.9--9.4% production regret, but the opened
evidence cannot change policy; the prevalence, oracle sweeps, and bounded
remaining validation question are in
[`ROUTE-PREVALENCE-CENSUS-RESULT-2026-08-10.md`](ROUTE-PREVALENCE-CENSUS-RESULT-2026-08-10.md).
The terminal prospective Cargo validation then screens 60 new repositories
and builds all nine frozen source-proxy survivors, but finds zero links in the
target leaf. No timing is opened and production remains unchanged. Under its
precommitted stop rule this closes ELF worker-routing research; the complete
census and rationale are in
[`MODERATE-CARGO-FINAL-VALIDATION-RESULT-2026-08-10.md`](MODERATE-CARGO-FINAL-VALIDATION-RESULT-2026-08-10.md).

The fallback rescue requires a first-32 mean of at least 32 KiB and a raw,
unscaled sum of the distinct first 32 and last 32 inputs of at least 24 MiB.
It runs only after the two original clauses decline, and therefore cannot
replace their measured actions. The normal first-64 estimate already prices
the head; the rescue adds at most 32 tail metadata probes. Explicit thread
controls, forced experimental routes, and non-ELF links do not pay those
additional probes.

The post pool is precreated and primed, then retained while the four-worker
bootstrap performs input expansion. The first fast-relink check after a full
link also runs in that bootstrap pool. A successful null or patch verdict arms
an advisory cache hint; repeated warm relinks run the check in the retained
post pool and avoid constructing an otherwise-unused bootstrap pool. Every
full link clears the hint, so ordinary edit-and-relink work keeps the measured
full-link lifecycle. Explicit thread settings preserve their historical
single-pool meaning. Mach-O, COFF, small hosts, low-fan-in large archives, and
other shapes outside the measured bands also retain the established path.

`BALD_ROUTE_DIR` remains an opt-in *recording* control. The automatic policy
uses only the cheap input count, parsed input kind, and byte estimate that exist
before expansion. The rejected post-expansion and post-extraction experiments
do not run in production. In particular, the byte-light 300--499-input leaf
keeps its proven precreated 4-to-8 route instead of making a later
relocation-based decision. Automatic routing performs no extra file probing or
parsing, and it neither requires nor emits workload records.

Audit the production decision against the matching single-pool control and
forced precreated actions with `scripts/route-production-sweep.py`. It
interleaves all arms, ranks Bald's internal total time, executes every output,
and requires one byte-identical output hash. Supply the predeclared matching
control with `--paired-single N`: automatic and `single-N` then run adjacently
in balanced order, and the summary records their median per-round ratio. When
the historical control is a forced precreated route, use `--paired-route N`
instead; it pairs automatic with `route-N` under the same protocol. Use that
paired ratio as the primary regression statistic; the independently shuffled
action medians remain useful for finding the oracle width, not for pricing a
small automatic/control difference on a noisy host. This is a validation
tool: freeze the workload, paired control, and acceptance rule before using
its oracle columns to judge a policy.

For a new workload whose established pool width is intentionally unknown,
pass a comma-separated set such as `--single-workers 8,12,24`. The summary
uses the fastest explicit single-pool median as its exploratory baseline while
retaining every arm separately. After that oracle has become training evidence,
freeze its width and pass it to `--paired-single` in the next validation. A
single value remains accepted for reproducing older frozen protocols.

## First experiment: worker-pool width

Set `BALD_ROUTE_DIR` to capture one schema-v5 JSON record per successful full
ELF link. Recording is off when the variable is absent or empty. Records omit
input and output paths; `BALD_ROUTE_WORKLOAD_ID`, when supplied by a collector,
is the only free-form identifier.

For a direct linker invocation, sweep widths in interleaved order and execute
every resulting program:

```sh
python3 scripts/route-sweep.py \
  --record-dir /home/user/reference/bald-routing/records \
  --output-root /dev/shm \
  --threads default,1,2,4,8,12,16 --runs 11 \
  -- /absolute/path/to/bald @/absolute/path/to/link.rsp
```

For a compiler or linker binary, add `--verify-arg=--version`; repeat
`--verify-arg` when execution needs several arguments. Multi-call binaries
that dispatch from their filename can set `--verify-argv0=busybox` (or their
equivalent) because every sweep output deliberately has a unique name.

Projects normally link through a compiler driver so it can supply the CRT,
library-search paths, and runtime libraries. Preserve that command and point
the driver at Bald, then add `--compiler-driver`; the sweep passes its Bald
controls through `-Wl,` and still takes phase timings from Bald's record rather
than timing the driver process. For example:

```sh
python3 scripts/route-sweep.py \
  --compiler-driver \
  --record-dir /home/user/reference/bald-routing/records \
  --threads 1,2,4,8 --runs 11 \
  -- clang --ld-path=/absolute/path/to/bald main.o libproject.a
```

The compiler command must perform only the link: do not include source files,
because compilation would then be repeated outside Bald's measured phases and
could replace the inputs between arms.

Large mmap outputs need real backing capacity. Choose `--output-root` on a
filesystem with room for the largest artifact; `/dev/shm` is fast when its
configured size is sufficient. A `SIGBUS` during output population generally
means that backing store filled or imposed a size limit, not a routing verdict.

Use `--verify exists` only for artifacts that cannot be executed directly,
such as shared libraries, and provide an independent structural or load test
in the surrounding corpus harness. The sweep disables Bald's full-link and
null-link caches, forces `--no-fork`, gives every run a fresh temporary output,
requires byte-identical outputs across widths, and reports timings captured
inside Bald before record I/O.

The initial label is the worker width with the lowest interleaved median. Do
not treat it as stable unless its margin survives repeat sessions on a quiet,
identified host.

The optional `default` arm exercises Bald's shipped pool-sizing policy and
reports the actual worker count it selected. Keep it in comparisons against a
global default; omit it when collecting only forced-width counterfactuals.

The default objective is time **after `expand`**, because the intended router
will have the observed archive/object shape only then. A plain sweep still
uses `--threads` for both expansion and later phases, so its post-expand score
is an offline counterfactual: different expansion widths can perturb cache
state. Use `--objective total` to study Bald's current single-pool policy.

For a valid two-stage experiment, fix expansion and sweep independently-built
post-expand pools:

```sh
python3 scripts/route-sweep.py \
  --bootstrap-threads 4 \
  --record-dir /home/user/reference/bald-routing/records \
  --threads 1,2,4,8,12,16 --runs 11 \
  -- /absolute/path/to/bald @/absolute/path/to/link.rsp
```

In the default `fresh` lifecycle, the bootstrap pool is dropped before the
post pool is built, so its idle workers cannot contaminate the measured stage.
Bootstrap construction and teardown fall before the objective boundary;
fresh post-pool construction is after it and is therefore priced as routing
overhead. Both local pools are explicitly primed because Rayon's local builder
may return before every worker is ready.
Schema v5 can record both actual widths, the pool lifecycle, a useful
intermediate pool and its refinement boundary, and an explicit `route-pool`
phase. The current production router and forced controls have no intermediate
stage and record both new fields as null; non-null values remain valid for the
preserved late-route experiment records.
`--objective post-pool` is available as a diagnostic for how the later work
scales once the replacement pool is ready; the default `post-expand` remains
the real routing objective because it prices the transition. This is still
forced experimental control, not a production routing policy.

Compare the fresh-pool control with an optimistic precreated post pool by
adding `--pool-lifecycle precreated`. That pool is built and primed before the
bootstrap pool, remains idle during expansion, and is entered after expansion.
Its construction moves into startup rather than disappearing: use the
`expand-work` CPU/wall samples to test idle-worker interference and `--objective
total` to price its full lifecycle. The forced width is known before expansion
in this control, so it is a bound on a reusable executor rather than a
deployable post-expansion routing policy. The current precise contract is in
[`schema-v5.md`](schema-v5.md). Historical records retain their original
contracts in [`schema-v4.md`](schema-v4.md) and
[`schema-v3.md`](schema-v3.md).

Use `--pool-lifecycle prewarmed` as the interference placebo: it performs the
same early selected-width construction and priming but drops that pool before
bootstrap and still constructs a fresh pool after expansion. Compare its
`expand-work` samples with `precreated`; this holds early initialization and
warmup approximately constant while changing whether the workers remain idle.
`scripts/route-lifecycle-analyze.py` compares matched `route-analyze` JSON
reports and requires the lifecycle names in their batch labels.

Per-invocation files make concurrent capture atomic but are inefficient for
long-term storage. Validate and compact a completed batch with:

```sh
python3 scripts/route-pack.py \
  /home/user/reference/bald-routing/records \
  /home/user/reference/bald-routing/batch-001.jsonl.gz
```

The packer refuses to overwrite an existing artifact and prints its byte size
and SHA-256. Inspect and back up the pack before using the explicit
`--remove-source` option. It accepts historical schema-v1 batches but refuses
to mix schema versions in one artifact.

Summarize one or more raw or packed workload sessions and price the regret of
one fixed width across them with:

```sh
python3 scripts/route-analyze.py \
  --json /home/user/reference/bald-routing/pilot-analysis.json \
  /home/user/reference/bald-routing/zlib.jsonl.gz \
  /home/user/reference/bald-routing/lua.jsonl.gz
```

Each input is treated as a distinct workload and must contain a stable shape.
The report uses equal workload weight, not equal invocation weight, so a build
that emits hundreds of near-identical binaries cannot dominate the score. A
winning width with a small margin still needs repeat sessions before it is a
credible label.

## Data and Git policy

- Keep checkouts, object files, response files, raw JSON records, and packed
  datasets outside the repository. `/.bald-routing/` is ignored as a safe
  local scratch option, but external durable storage is preferred.
- Track a small manifest for each public corpus: upstream URL, immutable
  commit or release, license, toolchain identity, build recipe, expected
  artifact/verifier, and SHA-256 checksums. Regenerate rather than vendor.
- Keep only tiny synthetic sources and hand-audited schema fixtures in Git.
  Do not commit generated objects merely because the source is small.
- Publish a large shareable dataset as a versioned, compressed artifact in
  object/release storage. Track its schema version, byte size, SHA-256, and
  retrieval instructions—not the payload. Git LFS should be an explicit
  repository-wide decision, not an accidental escape hatch.
- Run `python3 scripts/check-git-size.py` before committing. It examines both
  tracked and untracked, non-ignored files and rejects anything over 10 MiB.

## Sampling discipline

The unit of data is a **link invocation**, but the train/validation split is a
whole repository. Otherwise hundreds of near-identical test binaries from one
build can leak into both sides and make the router look more general than it
is. Record the source project separately in the external manifest, cluster or
weight repeated shapes, and retain entire projects as a final holdout.

Real repositories establish relevance. Synthetic corpora establish coverage:
vary input count, input size, archive extraction density, symbol and relocation
counts, debug/merge/unwind volume, output mode, and combinations designed to
fool a one-dimensional threshold.

The workload record is descriptive, not a correctness oracle. Every corpus
must still execute, load, or structurally validate the linked artifact.
