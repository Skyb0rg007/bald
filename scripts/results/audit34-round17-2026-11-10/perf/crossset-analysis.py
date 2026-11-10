from pathlib import Path
import json,random,statistics
p=Path(__file__).resolve().parent
sets=[json.loads((p/name).read_text()) for name in ['results.json','copy-block-0.json','copy-block-1.json','copy-block-2.json']]
result={'exploratory':True,'preregistered':False,'new_measurements':False,'note':'Post-hoc numerical summary only. Stratified intervals treat the four executable sets as fixed. Equal-set cluster intervals resample only four sets and are imprecise; neither is an acceptance equivalence test. No multiplicity adjustment.','workloads':{}}
for key in sets[0]:
 rows=[[b/a for a,b in zip(data[key]['raw']['baseline'],data[key]['raw']['patched'])] for data in sets]
 pooled=[x for row in rows for x in row];rng=random.Random(350171)
 strat=[];cluster=[]
 for _ in range(20000):
  samples=[rng.choices(row,k=len(row)) for row in rows]
  strat.append(statistics.median([x for row in samples for x in row]))
  chosen=rng.choices(rows,k=len(rows));cluster.append(statistics.median([statistics.median(rng.choices(row,k=len(row))) for row in chosen]))
 strat.sort();cluster.sort();medians=[statistics.median(row) for row in rows]
 result['workloads'][key]={'block_count':len(pooled),'set_median_ratios':medians,'set_positive_directions':sum(x>1 for x in medians),'sets_with_positive_lower95':sum(data[key]['bootstrap95'][0]>1 for data in sets),'pooled_block_median_ratio':statistics.median(pooled),'fixed_set_stratified_bootstrap95':[strat[499],strat[19499]],'equal_set_median_of_medians':statistics.median(medians),'four_set_cluster_bootstrap95':[cluster[499],cluster[19499]],'bootstrap_resamples':20000}
(p/'crossset-analysis.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
