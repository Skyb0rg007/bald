#!/usr/bin/env python3
"""Migrate only the obsolete ICF reuse proof after upstream removed that feature."""
from pathlib import Path
import argparse
import hashlib
import json

parser = argparse.ArgumentParser()
parser.add_argument('--apply', action='store_true')
args = parser.parse_args()
records = Path(__file__).resolve().parent.parent
history = records / 'historical-d112-cdcf'
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
old_plan = json.loads((history / 'performance-plan.json').read_text())
plan = json.loads((records / 'performance-plan.json').read_text())
assert plan['workloads'] == old_plan['workloads']
assert plan['measurement_policy'] == old_plan['measurement_policy']
assert sha(records / 'measure.py') == old_plan['helper_sha256']['measure.py']
assert sha(records / 'run-performance-qualification.py') == old_plan['helper_sha256']['run-performance-qualification.py']
measure = (records / 'measure.py').read_text()
measure = measure.replace('from elf_oracles import metadata_projection, symbol_attrs, tls_projection',
                          'from elf_oracles import elf, metadata_projection, symbol_attrs, tls_projection')
anchor = 'last_semantics = {}\n'
assert measure.count(anchor) == 1
measure = measure.replace(anchor, '''last_semantics = {}
last_fresh_icf = {}
def fresh_icf_projection(image):
    # Folded aliases need not survive .symtab. Their original table fixups
    # remain observable:512 input references must select16 distinct bodies.
    parsed = elf(image)
    wanted = {f'f{index}' for index in range(16)}
    symbols = {symbol['name']: {key: symbol[key] for key in ('value', 'section', 'type', 'bind', 'size')}
               for symbol in parsed['symbols']
               if symbol['table'] == '.symtab' and symbol['name'] in wanted}
    assert set(symbols) == wanted, ('fresh ICF oracle missing canonical symbols', image, symbols)
    assert all(symbol['section'] == '.text' and symbol['type'] == 2 and symbol['bind'] == 1
               and symbol['size'] > 0 and symbol['value'] > 0 for symbol in symbols.values()), (image, symbols)
    assert len({symbol['value'] for symbol in symbols.values()}) == 16, ('different bodies incorrectly folded', image, symbols)
    tables = [symbol for symbol in parsed['symbols'] if symbol['table'] == '.symtab' and symbol['name'] == 'table']
    assert len(tables) == 1, ('missing/ambiguous original pointer table', image, tables)
    table = tables[0]  # Plain assembly label: deliberately NOTYPE and size0.
    sections = [section for section in parsed['sections'] if section['name'] == table['section']]
    assert len(sections) == 1
    section = sections[0]
    data = bytes.fromhex(section['data'])
    word_size = 8 if parsed['header']['class'] == 2 else 4
    byte_order = 'little' if parsed['header']['endian'] == '<' else 'big'
    offset = table['value'] - section['address']
    assert offset >= 0 and offset + 512 * word_size <= len(data), ('pointer table exceeds file data', image)
    values = [int.from_bytes(data[offset + index * word_size:offset + (index + 1) * word_size], byte_order)
              for index in range(512)]
    assert all(value == symbols[f'f{index % 16}']['value'] for index, value in enumerate(values)), ('fresh ICF table fixup mismatch', image)
    return {'canonical_functions': symbols,
            'table': {'section': table['section'], 'address': table['value'], 'offset_in_file_data': offset,
                      'file_data_bytes': len(data), 'word_size': word_size, 'entry_count': 512,
                      'byte_count': 512 * word_size, 'values': values}}
''')
anchor = "    last_semantics[(name, arm)] = (semantic, oracle_ok)\n"
assert measure.count(anchor) == 1
measure = measure.replace(anchor, anchor + "    if name == 'elf-icf-proof-reuse':\n        last_fresh_icf[(name, arm)] = fresh_icf_projection(image)\n")
anchor = "            else:\n                assert (hits and max(hits) > 0) if spec.get('force_relink') else null_hit or (hits and max(hits) > 0), (name, arm, 'no required cache proof', stats_text)"
assert measure.count(anchor) == 1
measure = measure.replace(anchor, """            elif name == 'elf-icf-proof-reuse':
                # Upstream a7f3ff84fd deliberately removed the ICF store. Keep
                # the identical forced-full-link workload and prove fresh ICF.
                cache_file = root / arm / ('reuse-cache-' + name)
                assert spec.get('force_relink') and not null_hit
                assert cache_file.is_file() and cache_file.stat().st_size > 0
                assert all(value == 0 for value in hits), (name, arm, 'removed ICF reuse unexpectedly reported', stats_text)
                assert (name, arm) in last_fresh_icf
            else:
                assert (hits and max(hits) > 0) if spec.get('force_relink') else null_hit or (hits and max(hits) > 0), (name, arm, 'no required cache proof', stats_text)""")
anchor = "            cache_evidence[arm] = {'reported_reused_candidate_groups': hits, 'null_link_reported': null_hit, 'force_relink': bool(spec.get('force_relink')), 'unmeasured_stats_output': stats_text}\n"
assert measure.count(anchor) == 1
measure = measure.replace(anchor, anchor + """            if name == 'elf-icf-proof-reuse':
                cache_evidence[arm].update(icf_policy='Fresh full-link folding; upstream a7f3ff84fd removed ICF reuse',
                                           reported_reused_candidates_total=sum(hits),
                                           fresh_icf_projection=last_fresh_icf[(name, arm)])
""")
anchor = "    oracle_checks = {arm: [] for arm in bins}\n"
assert measure.count(anchor) == 1
measure = measure.replace(anchor, anchor + "    fresh_icf_folding_proofs = {arm: [] for arm in bins}\n")
anchor = "            oracle_checks[arm].append(oracle_ok)\n"
assert measure.count(anchor) == 1
measure = measure.replace(anchor, anchor + "            if name == 'elf-icf-proof-reuse':\n                fresh_icf_folding_proofs[arm].append(last_fresh_icf[(name, arm)])\n")
anchor = "'candidate_reference_checks': oracle_checks['candidate'],\n"
assert measure.count(anchor) == 1
measure = measure.replace(anchor, anchor + "                             'fresh_icf_folding_proofs': fresh_icf_folding_proofs,\n")
driver = (records / 'run-performance-qualification.py').read_text()
driver = driver.replace("    shutil.copy2(records / name, root / 'helper-snapshots' / name)\n    assert sha(root / 'helper-snapshots' / name) == digest", "    snapshot = root / 'helper-snapshots' / name\n    snapshot.parent.mkdir(parents=True, exist_ok=True)\n    shutil.copy2(records / name, snapshot)\n    assert sha(snapshot) == digest")
anchor = "        results.append(dict(name=name, **row, record='main38/report.json'))\n"
assert driver.count(anchor) == 1
driver = driver.replace(anchor, """        if name == 'elf-icf-proof-reuse':
            for arm in ['baseline', 'candidate']:
                evidence = row['unmeasured_cache_evidence'][arm]
                assert evidence['force_relink'] and not evidence['null_link_reported']
                assert evidence['reported_reused_candidates_total'] == 0
                assert all(value == 0 for value in evidence['reported_reused_candidate_groups'])
                proofs = row['fresh_icf_folding_proofs'][arm]
                assert len(proofs) == 3
                for proof in [evidence['fresh_icf_projection'], *proofs]:
                    symbols, table = proof['canonical_functions'], proof['table']
                    assert set(symbols) == {f'f{index}' for index in range(16)}
                    assert all(symbol['section'] == '.text' and symbol['type'] == 2 and symbol['bind'] == 1
                               and symbol['size'] > 0 and symbol['value'] > 0 for symbol in symbols.values())
                    assert len({symbol['value'] for symbol in symbols.values()}) == 16
                    assert table['entry_count'] == len(table['values']) == 512 and table['word_size'] in {4, 8}
                    assert table['byte_count'] == 512 * table['word_size'] and table['offset_in_file_data'] >= 0
                    assert table['offset_in_file_data'] + table['byte_count'] <= table['file_data_bytes']
                    assert all(value == symbols[f'f{index % 16}']['value'] for index, value in enumerate(table['values']))
""" + anchor)
for name, text in [('measure.py', measure), ('run-performance-qualification.py', driver)]:
    compile(text, name, 'exec')
    (Path(__file__).resolve().parent / ('planned-' + name)).write_text(text)
if args.apply:
    for name, text in [('measure.py', measure), ('run-performance-qualification.py', driver)]:
        (records / name).write_text(text)
        plan['helper_sha256'][name] = sha(records / name)
    migration = dict(upstream_commit='a7f3ff84fddb75d6a95da7995807e82e3f8eecb5',
                     reason='ICF store and reuse statistics deliberately removed upstream. Preserve exact forced-output-deleted workload; prove actual fresh folding on every image plus zero reported reuse.',
                     control='elf-icf-proof-reuse', positive_oracle='All512 original table fixups equal their16 distinct globalFUNC .text canonical symbol values f(i%16); checked on every image, bounds/ELFwordsize verified; plainlabel table may have size0.',
                     zero_reuse='No positive reused-candidate count; missing upstream report means total0, recorded explicitly.',
                     unchanged=['43workload names', 'all input hashes', 'all CLI argv/cwd/driver/output paths', 'AB/BA/AB3pairs', 'strict<1% everymedian', 'byteequality', 'all other independent oracles'],
                     historical_records='historical-d112-cdcf/preservation-manifest.json')
    plan.setdefault('upstream_control_proof_migrations', []).append(migration)
    plan['helper_sha256']['future-e155-migration/migrate-icf-proof.py'] = sha(Path(__file__).resolve())
    (records / 'performance-plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    (Path(__file__).resolve().parent / 'icf-proof-migration.json').write_text(json.dumps(migration, indent=2) + '\n')
print('Applied precise ICF proof migration' if args.apply else 'Prepared migration only; current helpers untouched')
