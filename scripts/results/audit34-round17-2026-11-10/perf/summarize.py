from pathlib import Path
import json
p=Path(__file__).resolve().parent
meta=json.loads((p/'final-production-identity.json').read_text())
assert meta['committed_production_manifest_verified']
main=json.loads((p/'results.json').read_text());copies=[json.loads((p/f'copy-block-{i}.json').read_text()) for i in range(3)]
keys=['local-large','local-large-near-script','local-large-overwrite'];count=0
for data,blocks in [(main,100)]+[(d,40) for d in copies]:
 assert list(data)==keys
 for case in keys:
  assert data[case]['blocks']==blocks
  assert len(data[case]['order'])==blocks
  for arm in ['baseline','patched']:
   assert len(data[case]['per_link_ms'][arm])==blocks
   assert all(len(batch)==3 for batch in data[case]['per_link_ms'][arm])
   count+=3*blocks
assert count==3960,count
def ratio(d):return f"{d['paired_ratio']:.3f} ({d['bootstrap95'][0]:.3f}–{d['bootstrap95'][1]:.3f})"
labels={'local-large':'GNU local large constant','local-large-near-script':'GNU near script alias','local-large-overwrite':'LLD unmatched OVERWRITE'}
rows='\n'.join(f"| {labels[k]} | {main[k]['baseline_ms']:.3f} | {main[k]['patched_ms']:.3f} | {ratio(main[k])} |" for k in keys)
copyrows='\n'.join(f"| {i} | "+' | '.join(ratio(data[k]) for k in keys)+' |' for i,data in enumerate(copies))
slow=[(name,key,d[key]['paired_ratio'],d[key]['bootstrap95']) for name,d in [('main',main)]+[(f'copy{i}',d) for i,d in enumerate(copies)] for key in keys if d[key]['bootstrap95'][0]>1]
summary={'baseline':meta['baseline'],'candidate':meta['candidate_commit'],'timed_outputs_checked':count,'datasets':{name:{key:{k:v for k,v in values.items() if k not in ('raw','per_link_ms','order')} for key,values in data.items()} for name,data in [('main',main)]+[(f'copy{i}',d) for i,d in enumerate(copies)]},'sets_with_interval_above_parity':slow}
(p/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
assessment=('No set establishes a slowdown. These fixtures show no repeatable regression; small losses remain possible within the measurement uncertainty.' if not slow else 'Some sets have intervals above parity; see summary.json. The full retained evidence requires assessment before claiming performance parity.')
text=f'''# Optimized ELF link-time check for AArch64 inputs

Compared initial pulled main `{meta['baseline'][:10]}` with completed repair
snapshot `{meta['candidate_commit'][:10]}`. The candidate includes concurrent
upstream changes, so a speed difference cannot be attributed solely to the fixes.
A complete manifest of {meta['production_file_count']:,} first-party production/build files
and root manifests matches the committed candidate tree. The full manifest,
aggregate digest and executable hashes are in `final-production-identity.json`.

Both standalone `bald-elf` binaries were built in the same scratch worktree
path and target directory with Rust 1.99.0:

```sh
cargo build --locked -p bald-elf --no-default-features --profile ci-test
```

The optimized profile inherits release semantics, with ThinLTO disabled and
16 codegen units. Build concurrency was adjusted to the four-vCPU cgroup
(two/eight jobs for the baseline cache build, four for the final candidate);
compiler flags, profile and paths were unchanged. This build disables GNU/LLVM LTO input support. Build/runtime
versions and paths are recorded in `environment.json`. No competing project
build was active during timing; shared cloud-host contention is uncontrolled.

## Corpus and protocol

`generate.py` assembles 257 corpus objects with LLVM MC 19.1.7: 32,768 named
functions and 65,536 GOT relocations in 256 small objects, plus a data object
with an unrelated local absolute constant at 8 GiB. The three cases are:

- GNU mode, ordinary small static image;
- GNU mode, the same image plus a near implicit-script alias used through GOT;
- LLD mode, the same pure native image plus an unmatched `OVERWRITE_SECTIONS`
  description; there are no init arrays.

The local constant exercises the performance-sensitive AArch64 file filter.
The near alias checks its script exception, while the unmatched overwrite
checks the added ownership helper on ordinary inputs. Every output executes
under qemu-aarch64 and must exit 42.

Timing uses CPU 0 on the x86-64 host, explicit `--threads=1`,
`RAYON_NUM_THREADS=1`, cache disabled and `--no-fork`. Each timed interval
includes process startup, link completion and teardown; output execution is
outside the interval. Explicit foreground mode avoids overlapping background
link children. Default forked-mode latency is outside this assessment.

The main run has 100 seeded balanced AB/BA pair blocks per workload. Each arm
averages three checked links after five warmups. All three independent
executable-copy sets were planned before seeing data; each uses
`cp --reflink=never`, 40 balanced blocks per workload, the same three-link
means and five warmups. The original two-workload plan and subsequent
scope-driven revisions, all made before any timings, are retained in
`plan-original-two-workloads.json` and `plan.json`.

All **3,960 timed outputs** passed their runtime check. The statistic is the
median of paired block-level candidate/baseline mean-time ratios; intervals
use 10,000 paired-block bootstrap resamples, conditional on each executable
set. No pooled interval hides executable-copy variation.

## Results

| Link | Baseline median block mean ms | Candidate median block mean ms | Paired B/A (95% interval) |
|---|---:|---:|---:|
{rows}

| Independent copy set | GNU local constant B/A (95% interval) | GNU near script B/A (95% interval) | LLD overwrite B/A (95% interval) |
|---|---:|---:|---:|
{copyrows}

{assessment}
No result was removed or selected for a favorable outcome. Raw individual
samples, block means, pair orders and console logs are retained. No
outcome-based rerun is part of this preplanned assessment.

## Correctness and scope

The optimized snapshot's native runtime checks are recorded in
`optimized-native-smoke.log`; the unified binary's broader audit and cross-
architecture validation are recorded in the parent repair report.

These timings qualify three static ELF workloads with AArch64 input objects
on an x86-64 host. They do not qualify LTO inputs, incremental links, shared
links, other targets/thread counts, production ThinLTO, default forked mode,
or the unified binary's mimalloc constructor. No universal zero-regression
guarantee follows from this sample.

To reproduce, place binaries matching the recorded hashes as `baseline-ld`
and `patched-ld` beside the scripts, then run:

```sh
python3 generate.py
taskset -c 0 python3 measure.py
taskset -c 0 python3 confirm-copies.py
```
'''
(p/'README.md').write_text(text)
print(json.dumps({'checked_outputs':count,'sets_with_interval_above_parity':slow,'main':{k:ratio(v) for k,v in main.items()}},indent=2))
