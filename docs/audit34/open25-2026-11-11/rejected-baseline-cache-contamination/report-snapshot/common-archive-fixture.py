#!/usr/bin/env python3
"""Frozen GCC COMMON/archive inputs and independent value/ELF extraction proofs."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from elf_oracles import elf

records = Path(__file__).resolve().parent

def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def environment():
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
    env.pop('BALD_R17_TRACE_DEMAND', None)
    return env

def check_inputs(plan):
    for name, expected in plan['fixture_sha256'].items():
        assert sha(records / name) == expected, ('common fixture changed', name)
    for name, expected in plan['external_file_sha256'].items():
        assert sha(name) == expected, ('common platform input changed', name)
    for name, expected in plan['helper_sha256'].items():
        assert sha(records / name) == expected, ('common helper changed', name)

def prepare(root, plan):
    root = Path(root).resolve()
    assert not root.exists(), 'Preserve all earlier attempts.'
    root.mkdir(parents=True)
    work = root / 'working'
    work.mkdir()
    (work / 'bin').mkdir()
    (work / 'compiler-tmp').mkdir()
    (work / 'bin/ld').symlink_to(records / 'common-link-wrapper.py')
    for name in plan['copied_inputs']:
        shutil.copyfile(records / 'common-archive-fixtures' / name, work / name)
    return work

def check_work_inputs(work, plan):
    for name in plan['copied_inputs']:
        assert sha(Path(work) / name) == plan['fixture_sha256']['common-archive-fixtures/' + name], ('copied input changed', name)

def run(binary, work, result_dir, plan, counter=None, trace_files=None):
    work = Path(work).resolve()
    result_dir = Path(result_dir).resolve()
    result_dir.mkdir(parents=True, exist_ok=False)
    check_work_inputs(work, plan)
    image = work / 'out'
    image.unlink(missing_ok=True)
    log = result_dir / 'wrapper.jsonl'
    env = dict(environment(), BALD_COMMON_BINARY=str(Path(binary).resolve()),
               BALD_COMMON_WRAPPER_LOG=str(log), TMPDIR=str(work / 'compiler-tmp'))
    if counter:
        env.update(BALD_COMMON_COUNTER=str(Path(counter).resolve()), BALD_COMMON_VALGRIND=plan['valgrind'],
                   VALGRIND_LIB=plan['valgrind_lib'])
    else:
        env.pop('BALD_COMMON_COUNTER', None)
    command = [plan['gcc'], '-B' + str(work / 'bin') + '/', *plan['gcc_arguments']]
    outer = [plan['strace'], '-f', '-qq', '-e', 'trace=file', '-o', str(trace_files)] if trace_files else []
    result = subprocess.run([*outer, *command], cwd=work, env=env, capture_output=True, timeout=180)
    check_work_inputs(work, plan)
    (result_dir / 'link.stdout').write_bytes(result.stdout)
    (result_dir / 'link.stderr').write_bytes(result.stderr)
    receipt = {'command': command, 'cwd': str(work), 'binary': str(binary), 'binary_sha256': sha(binary),
               'returncode': result.returncode, 'counter': str(counter) if counter else None}
    assert result.returncode == 0, (receipt, result.stderr.decode(errors='replace'))
    logs = [json.loads(line) for line in log.read_text().splitlines()]
    actual = [row for row in logs if row['actual_link']]
    assert len(actual) == 1 and actual[0]['instrumented'] == bool(counter), logs
    receipt['linker_parent_pid'] = actual[0]['pid']
    (result_dir / 'link-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    shutil.copyfile(image, result_dir / 'out')
    return receipt

def projection(image, plan):
    parsed = elf(image)
    assert parsed['header']['class'] == 2 and parsed['header']['machine'] == 62 and parsed['header']['type'] == 3
    symbols = [symbol for symbol in parsed['symbols'] if symbol['table'] == '.symtab']
    dynsym = [symbol for symbol in parsed['symbols'] if symbol['table'] == '.dynsym']
    wanted = {f'cm_{index}' for index in range(plan['common_count'])}
    imported = {symbol['name']: {key: symbol[key] for key in ('bind', 'type', 'visibility', 'section', 'size')}
                for symbol in dynsym if symbol['name'] in wanted}
    assert set(imported) == wanted, ('missing COMMON imports', set(imported))
    assert all(value['bind'] == 1 and value['type'] == 1 and value['visibility'] == 0 and value['section'] == ''
               for value in imported.values()), imported
    assert not any(symbol['name'].startswith(('collision_marker_', 'unused_')) for symbol in symbols), 'unexpected archive member extracted'
    anchor = [symbol for symbol in symbols if symbol['name'] == 'anchor']
    assert len(anchor) == 1 and anchor[0]['bind'] == 1 and anchor[0]['type'] == 2 and anchor[0]['section'] == '.text'
    section = next(section for section in parsed['sections'] if section['name'] == '.text')
    at = anchor[0]['value'] - section['address']
    assert bytes.fromhex(section['data'])[at:at + anchor[0]['size']] == b'\x31\xc0\xc3', anchor
    rows = []
    for section in parsed['sections']:
        if section['type'] != 4:
            continue
        data = bytes.fromhex(section['data'])
        assert len(data) % 24 == 0
        for at in range(0, len(data), 24):
            offset, info, addend = struct.unpack_from('<QQq', data, at)
            index = info >> 32
            if index and dynsym[index - 1]['name'] in wanted:
                rows.append({'name': dynsym[index - 1]['name'], 'type': info & 0xffffffff, 'addend': addend})
    assert len(rows) == plan['common_count'] and {row['name'] for row in rows} == wanted, rows
    assert all(row['type'] == 6 and row['addend'] == 0 for row in rows), rows
    return {'common_imports': imported, 'common_relocations': sorted(rows, key=lambda row: row['name']),
            'collision_members_unextracted': plan['common_count'],
            'unrelated_members_unextracted': plan['unrelated_member_count'],
            'unrelated_symbols_absent': plan['unrelated_member_count'] * plan['symbols_per_unrelated_member'],
            'anchor_body_hex': '31c0c3'}

def verify(work, result_dir, plan):
    work = Path(work)
    result_dir = Path(result_dir)
    check_work_inputs(work, plan)
    runtime = subprocess.run([str(work / 'out')], cwd=work, env=environment(), capture_output=True, timeout=20)
    (result_dir / 'runtime.stdout').write_bytes(runtime.stdout)
    (result_dir / 'runtime.stderr').write_bytes(runtime.stderr)
    assert runtime.returncode == 0 and runtime.stdout.decode() == plan['expected_stdout'], (runtime.returncode, runtime.stdout, runtime.stderr)
    actual = projection(work / 'out', plan)
    reference = projection(records / 'common-archive-fixtures/gnu.out', plan)
    assert actual == reference, ('COMMON metadata differs from GNU', actual, reference)
    proof = {'status': 'passed', 'stdout': runtime.stdout.decode(), 'exit': runtime.returncode,
             'all_64_values_match_gnu': True, 'metadata_matches_gnu': True, 'projection': actual,
             'output_sha256': sha(work / 'out'), 'gnu_reference_sha256': sha(records / 'common-archive-fixtures/gnu.out')}
    (result_dir / 'oracle-proof.json').write_text(json.dumps(proof, indent=2) + '\n')
    return proof
