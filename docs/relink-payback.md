# Automatic relink payback policy

Incremental linking permits cold execution when preparing the next cache is
unlikely to repay its cost. The current implementation is deliberately narrow:
ordinary x86-64 ELF final links with at least 129 cached loose objects and a
1 MiB output, no section GC, ICF, linker script, input remapping, output
compression, or explicit LTO plugin.
Other links retain the existing null, patch, structural-replan and full-link
routing. This is not a general promise that incremental linking always wins.

`bald-relink-cost` separates execution cost from cache-refresh cost. A bounded
64-outcome window estimates the probability of a future fast relink, with a
Laplace prior so an unseen fast link remains possible. Full execution, fast
execution and teardown refresh are measured in wall and process CPU time and
normalized by input bytes plus 4 KiB per file. The first eligible full link
records execution separately from cache preparation. Eight full observations
retain the usual exponentially weighted payback model. Before that, at least
three full preparations and no observed fast opportunity can establish early
payback. The lower execution and refresh costs of the three most recent
preparations bound the prepared alternative; their upper costs bound cold and
recovery work. An early reuse prior of two unseen fast outcomes and two unseen
full outcomes charges `2 / (n + 4)` recovery risk when none has been seen; the mature Laplace
prior instead charges `1 / (n + 2)`. These are expected-cost allowances, not
statistical confidence guarantees about future edit sequences. Until inspection
has been measured, early predictions reserve 25% of full execution for it.
Noisy or small margins therefore tend to retain the eight-observation path. Successful
patches require a measured full execution and either three consistently slow
recent patches or the mature eight-fast-outcome fallback. The minimum recent
patch cost must exceed cold execution plus all allowances in both wall and CPU;
a cheap outlier or missing evidence prevents early advice. Full preparations
and patches keep separate recent-cost episodes, preserved through cold links.
It charges the estimated lost fast-link saving,
including a recovery full link, unchanged input work, inspection cost, a 5%
execution uncertainty allowance, and 25% of refresh cost plus 50 microseconds.
Both wall and CPU must predict a saving. Foreground recording savings are not
credited, making the initial model conservative. Cold-only advisory recording
costs are included in observed cold execution.

Only a potentially profitable prediction triggers another input inspection.
This bounded pass reads file metadata and 20-byte ELF headers. At least 128
objects must have changed size or recorded metadata. A same-size candidate
with a known preceding content hash and at most 64 KiB is sampled once; an
unchanged sample abstains so timestamp churn retains its null opportunity.
The sample is bounded independently of total input size. Unchanged work is limited to
64 KiB including file weights; merge-scan data, archives, DSOs, bitcode and
unknown replacements abstain. Workloads whose size changed by more than a
factor of two also abstain. An unprofitable inspection has an eight-link
cooldown once mature. Early failed probes wait at most two links and cannot
delay the eight-full-sample fallback. No inspection result ever authorizes output or table reuse.

A cold choice invalidates both loaded-cache argument keys before constructing
the input context. If invalidation fails, ordinary recording remains enabled.
Lookup, derived recording and full cache refresh are omitted throughout the
cold invocation; the old cache cannot claim the new output. Eligible Unix
links retain an input-only recorder, while other cold links disable recording.
A successful cold link stores an advisory identity summary: 32 bytes per input
plus a 40-byte header, bounded to 65,536 inputs. It includes input times and
the optional sample hash, so subsequent edits compare with the last cold
invocation rather than the old cache. Its checksum is bound into the
history record; its output metadata must still match before use. Consecutive
broad edits can therefore remain cold, including edits returning to the old
cache's input sizes or bytes. Unsupported localized edits prepare again. Null
invocations
can use the compact correctness record described below; without it they also
prepare. Missing, stale or corrupt summaries also prepare. The summary never
authorizes reuse.

After a successful cold link, the input-only recorder can publish
`<cache>.null`: an ordinary correctness-cache image with zero derived entries.
It records the actual inputs consumed, negative lookups, warnings and environment
probes, and uses the existing complete null verifier and transactional commit.
Strict argument identity binds both the primary and compact cache namespaces;
input aliases still undergo the primary namespace policy. There is no relaxed
rename proof. An explicit output-content digest, captured before release to
the caller, is mandatory even when timestamps appear precise. Recently changed
routing mappings are copied before parsing and their private generations are
hashed at publication; borrowed racy views cannot certify the output.
Settled input generations use the ordinary metadata proof. An advisory summary
never contributes correctness evidence.

The initial scope requires 129–65,536 actual inputs, at most 64 MiB of input
work and output, and at most 16 MiB of encoded manifest. Chroot, layout maps
and reports requiring input reads use normal linking. Missing, damaged, mismatched or
unwritable compact records safely leave full recovery available. Selection checks argument, namespace and metadata eligibility. The backend
performs the complete proof once and commits its owned plan through the normal
null transaction. A late proof miss switches to the primary namespace before
full input expansion, so one full recovery republishes the primary cache. Null links update only the compact record; they do
not re-own the invalidated patch cache.

Eligible static x86-64 links without build IDs, zero-to-BSS conversion or
content-dependent section ordering also retain a bounded
`<cache>.null.layout` record. It binds final
writable `.data` placements and a structural fingerprint to the compact
ledger's generation and strict namespace identity. Fingerprints are captured
before releasing the caller; publication matches the actual source views and
rechecks input generations. Outputs have at most 4,096 sections. Each record
covers at most 4 MiB and 256 sections;
the auxiliary file is bounded to 16 MiB. No symbol or relocation cache is built.
A localized edit to at most 128 recorded files runs the complete input/output
proof once, copies changed inputs privately, and checks their structural
fingerprints. Code, symbols, strings, headers and relocation records (including
explicit addends) stay exact. Only on an edit does the patcher derive relocation
windows: it accepts RELA kinds that overwrite their complete fields and copies
only the raw gaps, retaining the existing applied output fields. Raw source
bytes overwritten by those relocations do not affect a full link's output.
The existing
transactional patch protocol writes those gaps and refreshes the mandatory
output seal. Following nulls and data edits retain this compact ledger.
Missing, corrupt or mismatched placements, changed structure, resized inputs,
unsupported relocation kinds, dynamic/TLS outputs and compressed or aliased
data decline to full primary recovery. The metadata is correctness evidence,
never policy advice. Capturing and sealing it count in cold-link costs.

A verified compact null captures the output identity before and after its
successful timestamp update. After commit, advice can rebind an existing cold
summary only when its original output binding and scoped policy checksum still
match. Source records and model observations stay unchanged. This preserves
broad-edit advice across nulls without using advice as correctness evidence.
Missing or mismatched summaries still prepare; data patches do not rebind them. Compact publication and content sealing cost real work and
count in cold observations and complete-sequence benchmarks.

A recovery full link is a censored fast opportunity: the policy caused the
missing cache. It resets full-heavy confidence instead of learning that another
full link was intrinsically necessary. After an actual fast episode ends in a
full rebuild, old full-heavy history is reset too. This allows sustained broad
edits to stay cold while adapting quickly when small edits return.
Null and localized patch links retain the recent-fast hint and skip subsequent
policy-file I/O, census and timing syscalls. Patches changing at least 128 objects
and all but one cached input leave that hint clear, so their real wall and CPU
costs continue to train the model. A successful patch is not assumed profitable.

ELF patches allow at most 1,024 changed files and independently cap candidate
inspection at 64 MiB. A larger timestamp sweep can still repair unchanged
content, but it falls back after finding more than eight real edits. These
performance limits never replace the complete input and output proofs.

The advisory file `<cache>.relink-policy` is a fixed 256-byte, checksummed,
versioned record scoped to the linker binary and strict argument identity.
It and the cold input summary are replaced atomically. Torn or mismatched
pairs default to preparation; neither affects correctness proofs. Missing,
corrupt, stale or incompatible advice defaults to preparing. `BALD_CACHE=0`
never reads or writes it. Observations are committed only after a successful
link and cache-recording finalization. The primary or compact correctness
cache supplies all reuse evidence independently of the advisory files.

With `--stats`, an automatic cold choice reports:

```
relink strategy: cold execution; cache preparation deferred (measured payback policy)
```

`scripts/bench-relink-payback.py` measures whole sequences while retaining
naturally learned history, checks every input/output across cached baseline,
automatic candidate and cache-disabled roles, and includes the training period
in its totals. `--sequence=phase-shift` checks broad edits followed by null and
localized changes. The existing isolated-relink harness clears cache files
between roles and therefore cannot evaluate this adaptive policy.

For short- and long-burst diagnostics, `--sequence=burst --train=N` measures
exactly N broad edits followed by null, null, localized edit, null. All four
recovery/fast opportunities count in its complete total. `--same-size` toggles
object bodies without changing their length. The common seed is outside exec
timing, and every subsequent learning link remains in the totals.
`--sequence=unchanged` instead follows the same N edits with four null
invocations, isolating unchanged recovery without removing proof creation
from the measured training costs. Rows retain compact record sizes.
