#!/usr/bin/env python3
"""Frozen safe new-definition fixture and independent ELF/runtime oracles."""
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
from elf_oracles import elf

records = Path(__file__).resolve().parent

def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def environment(cache=True):
    result = dict(os.environ, RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
    result.pop('BALD_CACHE', None)
    if not cache:
        result['BALD_CACHE'] = '0'
    return result

def command(argv, directory, *, cache=True, expected_exit=0):
    result = subprocess.run(list(map(str, argv)), cwd=directory, env=environment(cache), capture_output=True)
    assert result.returncode == expected_exit, (argv, result.returncode, result.stdout, result.stderr)
    return result

def check_inputs(plan):
    for name, expected in plan['fixture_sha256'].items():
        assert sha(records / name) == expected, ('fixture changed', name)
    for name, expected in plan['external_file_sha256'].items():
        assert sha(name) == expected, ('platform input changed', name)

def prepare(binary, directory, plan):
    """Fresh before-link/cache, then an actual atomic edit; no counters here."""
    check_inputs(plan)
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    for name in plan['copied_inputs']:
        shutil.copyfile(records / 'incremental-fixtures' / name, directory / name)
    arguments = json.loads((records / 'incremental-fixtures/arguments.json').read_text())
    shutil.copyfile(directory / 'changed-before.o', directory / 'changed.o')
    # The installed Valgrind wrapper appends /usr/lib/debug to
    # LD_LIBRARY_PATH, which GNU bald legitimately hashes into cache identity.
    # Warm and measured linker invocations must share that exact context.
    warm_trace = directory / 'fresh-warmup-no-collection.cg'
    warm_command = [plan['valgrind'], '--tool=callgrind', '--trace-children=no',
                    '--collect-atstart=no', f'--callgrind-out-file={warm_trace}', str(binary), *arguments]
    warm_env = environment()
    warm_env['VALGRIND_LIB'] = plan['valgrind_lib']
    result = subprocess.run(warm_command, cwd=directory, env=warm_env, capture_output=True)
    (directory / 'fresh-warmup.stdout').write_bytes(result.stdout)
    (directory / 'fresh-warmup.stderr').write_bytes(result.stderr)
    assert result.returncode == 0, (warm_command, result.returncode, result.stdout, result.stderr)
    warm_text = warm_trace.read_text()
    events = re.search(r'^events:\s*(.+)$', warm_text, re.M)
    assert events and events[1].split() == ['Ir'], 'Unexpected warmup counter events.'
    disabled = re.search(r'^summary:\s*(\d+)\s*$', warm_text, re.M)
    assert disabled and int(disabled[1]) == 0, 'Warmup instruction collection must stay disabled.'
    assert b'bald: replace-link:' not in result.stderr and b'bald: null-link:' not in result.stderr
    before = command([directory / 'out'], directory, expected_exit=1)
    assert before.stdout.decode() == plan['expected_before_stdout']
    (directory / 'fresh-warmup-runtime.stdout').write_bytes(before.stdout)
    before_sha = sha(directory / 'out')
    temporary = directory / 'changed-new.o'
    shutil.copyfile(directory / 'changed-after.o', temporary)
    temporary.replace(directory / 'changed.o')
    assert sha(directory / 'changed.o') == plan['fixture_sha256']['incremental-fixtures/changed-after.o']
    receipt = {'binary': str(binary), 'binary_sha256': sha(binary), 'cwd': str(directory),
               'arguments': arguments, 'fresh_full_link': True, 'before_output_sha256': before_sha,
               'warmup_command': warm_command, 'warmup_valgrind_lib': plan['valgrind_lib'],
               'warmup_collection_disabled': True, 'warmup_summary_ir': 0,
               'warmup_trace': str(warm_trace), 'warmup_trace_sha256': sha(warm_trace),
               'cache_relevant_parent_environment': {name: os.environ.get(name) for name in ['LD_LIBRARY_PATH', 'LD_RUN_PATH']},
               'before_runtime_stdout': before.stdout.decode(), 'after_input_sha256': sha(directory / 'changed.o')}
    (directory / 'prepared.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt

def function_bytes(parsed, symbol):
    sections = [section for section in parsed['sections'] if section['name'] == symbol['section']]
    assert len(sections) == 1, symbol
    section = sections[0]
    offset = symbol['value'] - section['address']
    size = symbol['size']
    data = bytes.fromhex(section['data'])
    assert size > 0 and offset >= 0 and offset + size <= len(data), symbol
    return data[offset:offset + size]

def symbols(parsed):
    return {symbol['name']: symbol for symbol in parsed['symbols'] if symbol['table'] == '.symtab'}

def verify(directory, stats_path, plan):
    """Actual patch selection, every untouched function's bytes, runtime, GNU."""
    check_inputs(plan)
    directory = Path(directory).resolve()
    stats = Path(stats_path).read_text()
    assert 'bald: replace-link:' in stats and 'incremental re-place declined' not in stats, stats
    assert 'bald: null-link:' not in stats and 'bald: patch-link:' not in stats, stats
    image = elf(directory / 'out')
    assert image['header']['class'] == 2 and image['header']['machine'] == 62 and image['header']['type'] == 2
    output = symbols(image)
    metadata = elf(records / 'incremental-fixtures/metadata.o')
    originals = symbols(metadata)
    wanted = {f'untouched_{index}' for index in range(plan['untouched_symbol_count'])}
    assert {name for name in output if name.startswith('untouched_')} == wanted
    bodies = {}
    for name in sorted(wanted):
        symbol = output[name]
        assert symbol['bind'] == 1 and symbol['type'] == 2 and symbol['visibility'] == 0
        body = function_bytes(image, symbol)
        assert body == function_bytes(metadata, originals[name]), ('untouched code changed', name)
        bodies[name] = hashlib.sha256(body).hexdigest()
    edited = elf(records / 'incremental-fixtures/changed-after.o')
    new_name = plan['new_definition']
    assert output[new_name]['bind'] == 1 and output[new_name]['type'] == 2
    assert function_bytes(image, output[new_name]) == function_bytes(edited, symbols(edited)[new_name])
    assert output[new_name]['section'] == '.bald.text', 'the newly defined code must really be re-placed'
    for program in image['programs']:
        if program['type'] == 1:
            assert program['file_size'] <= program['memory_size']
    runtime = command([directory / 'out'], directory)
    assert runtime.stdout.decode() == plan['expected_after_stdout']
    (directory / 'runtime.stdout').write_bytes(runtime.stdout)
    (directory / 'runtime.stderr').write_bytes(runtime.stderr)
    arguments = json.loads((records / 'incremental-fixtures/arguments.json').read_text())
    arguments = [arg for arg in arguments if arg not in {'--incremental', '--no-fork', '--stats', '--threads=1'}]
    arguments[arguments.index('-o') + 1] = 'gnu-reference'
    reference_link = command([plan['gnu_reference'], *arguments], directory, cache=False)
    (directory / 'gnu-reference-link.stdout').write_bytes(reference_link.stdout)
    (directory / 'gnu-reference-link.stderr').write_bytes(reference_link.stderr)
    reference = command([directory / 'gnu-reference'], directory)
    assert reference.stdout == runtime.stdout
    (directory / 'gnu-reference-runtime.stdout').write_bytes(reference.stdout)
    proof = {'status': 'passed', 'actual_replace_link': True, 'all_untouched_function_bytes_equal': True,
             'untouched_symbol_count': len(wanted), 'untouched_body_sha256': bodies,
             'new_definition': new_name, 'new_definition_section': output[new_name]['section'],
             'new_definition_body_matches_input': True, 'stdout': runtime.stdout.decode(), 'exit': runtime.returncode,
             'gnu_reference_stdout': reference.stdout.decode(), 'gnu_reference_exit': reference.returncode,
             'output_sha256': sha(directory / 'out'), 'gnu_reference_sha256': sha(directory / 'gnu-reference'),
             'stats_sha256': sha(stats_path)}
    (directory / 'oracle-proof.json').write_text(json.dumps(proof, indent=2) + '\n')
    return proof
