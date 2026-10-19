#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Native functional and live source/type/local/stack checks for captured apps."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

import windows_app_common as common
from script_support import save_json


def functional_cases(name: str, fixture: Path, directory: Path | None = None) -> list[dict]:
    if name == 'blender':
        return [{'arguments': ['--background', '--factory-startup', '--python-exit-code', '1', '--python', str(fixture / 'check.py')],
                 'exit_code': 0, 'stdout_contains': 'BALD_BLENDER_OK:26', 'stderr_forbidden': 'Traceback'}]
    if name == 'clang':
        base = ['-cc1', '-triple', 'x86_64-pc-windows-msvc', '-x', 'c++', '-std=c++17']
        return [{'arguments': [*base, '-O2', '-emit-llvm', '-o', '-', str(fixture / 'compile.cpp')],
                 'exit_code': 0, 'stdout_contains': 'ret i32 42'},
                {'arguments': [*base, '-fsyntax-only', str(fixture / 'invalid.cpp')],
                 'exit_code': 1, 'stderr_contains': 'BALD_EXPECTED_DIAGNOSTIC'}]
    if name == 'lld':
        if directory is None:
            raise ValueError('LLD validation needs an independent output directory')
        output = directory / 'lld-functional.exe'
        return [{'arguments': ['-flavor', 'link', '/nologo', '/entry:mainCRTStartup', '/subsystem:console',
                               '/nodefaultlib', '/out:' + str(output), str(fixture / 'entry.obj'),
                               str(fixture / 'kernel32.lib')],
                 'exit_code': 0, 'run_output': str(output), 'output_exit_code': 42},
                {'arguments': ['-flavor', 'link', '/nologo', '/entry:missing_entry', '/subsystem:console',
                               '/nodefaultlib', '/out:' + str(directory / 'invalid.exe'), str(fixture / 'entry.obj')],
                 'exit_code': 1, 'stderr_contains': 'undefined symbol'}]
    if name == 'sqlite':
        sql = ('CREATE TABLE t(x); BEGIN; INSERT INTO t VALUES(17),(25); COMMIT; SELECT sum(x) FROM t; '
               'BEGIN; DELETE FROM t; ROLLBACK; SELECT count(*) FROM t; '
               'CREATE VIRTUAL TABLE f USING fts5(body); INSERT INTO f VALUES(\'alpha beta\'); '
               'SELECT body FROM f WHERE f MATCH \'beta\'; SELECT json_extract(\'{"v":42}\',\'$.v\'); '
               'PRAGMA integrity_check;')
        return [{'arguments': [':memory:', sql], 'exit_code': 0,
                 'stdout': '42\n2\nalpha beta\n42\nok\n'}]
    if name == 'ripgrep':
        base = ['--no-config', '--color', 'never', '--threads', '1', '-n', '--no-filename']
        return [
            {'arguments': [*base, 'needle|βeta', str(fixture / 'search.txt')], 'exit_code': 0,
             'stdout': '2:needle one\n3:βeta\n4:needle two\n'},
            {'arguments': [*base, 'NOT_PRESENT_924631', str(fixture / 'search.txt')], 'exit_code': 1, 'stdout': ''},
        ]
    if name == 'godot':
        return [{'arguments': ['--headless', '--path', str(fixture), '--script', str(fixture / 'check.gd')],
                 'exit_code': 0, 'stdout_contains': 'BALD_GODOT_OK:42', 'stderr_forbidden': 'SCRIPT ERROR'}]
    raise ValueError(f'No validation adapter for {name}')


def debug_config(name: str, source: Path, fixture: Path) -> dict:
    relative = {'sqlite': 'shell.c', 'ripgrep': 'crates/core/main.rs', 'godot': 'main/main.cpp',
                'clang': 'clang/tools/driver/driver.cpp', 'lld': 'lld/tools/lld/lld.cpp',
                'blender': 'source/creator/creator.cc'}[name]
    path = source / relative
    lines = path.read_text(encoding='utf-8').splitlines()
    if name == 'blender':
        line = next(i + 1 for i, text in enumerate(lines) if '  main_callback_setup();' in text)
        return {'file': path, 'line': line, 'arguments': ['--background', '--factory-startup', '--version'],
                'variables': ['argc', 'C->data.recursion', 'C->data.py_init'],
                'patterns': [r'\(int\) argc = 4\b', r'\(int\) C->data.recursion = 0\b',
                             r'\(bool\) C->data.py_init = false\b'],
                'stack': [r'\bmain\b', r'__scrt_common_main']}
    if name == 'clang':
        line = next(i + 1 for i, text in enumerate(lines) if 'if (llvm::Error Err = expandResponseFiles(' in text)
        return {'file': path, 'line': line, 'arguments': ['--version'],
                'variables': ['Args.Size', 'Args.Capacity', 'ToolContext.NeedsPrependArg'],
                'patterns': [r'\(unsigned int\) Args.Size = 2\b', r'\(unsigned int\) Args.Capacity = 256\b',
                             r'\(bool\) ToolContext.NeedsPrependArg = false\b'],
                'stack': [r'\bclang_main\b', r'\bmain\b']}
    if name == 'lld':
        line = next(i + 1 for i, text in enumerate(lines) if 'if (!inTestVerbosity()) {' in text)
        return {'file': path, 'line': line, 'arguments': ['-flavor', 'link', '/version'],
                'variables': ['args.Length', 'args.Data[1]'],
                'patterns': [r'\(unsigned long long\) args.Length = 4\b',
                             r'\(const char \*const\) args.Data\[1\] = 0x[0-9a-fA-F]+ "-flavor"'],
                'stack': [r'\blld_main\b', r'\bmain\b']}
    if name == 'sqlite':
        start = next(i for i, line in enumerate(lines) if '  main_init(&data);' in line)
        line = next(i + 1 for i in range(start + 1, len(lines)) if '  sqlite3_initialize();' in lines[i])
        return {'file': path, 'line': line, 'arguments': [':memory:', 'SELECT 42;'],
                'variables': ['argc', 'data.mode', 'data.cMode'],
                'patterns': [r'\(int\) argc = 3\b', r'\(int\) data.mode = 2\b', r'\(int\) data.cMode = 2\b'],
                'stack': [r'\bw?main\b', r'__scrt_common_main']}
    if name == 'ripgrep':
        line = next(i + 1 for i, line in enumerate(lines) if 'let search_result = match searcher.search(&haystack) {' in line)
        return {'file': path, 'line': line, 'arguments': ['--threads', '1', 'needle', str(fixture / 'search.txt')],
                'variables': ['mode', 'haystack.strip_dot_prefix', 'searcher.config.search_zip'],
                'patterns': [r'\(rg::flags::lowargs::SearchMode\) mode = Standard\b',
                             r'\(bool\) haystack.strip_dot_prefix = false\b',
                             r'\(bool\) searcher.config.search_zip = false\b'],
                'stack': [r'rg::search', r'rg::main']}
    start = next(i for i, line in enumerate(lines) if 'Error Main::setup(' in line)
    line = start + 2
    return {'file': path, 'line': line,
            'arguments': ['--headless', '--path', str(fixture), '--script', str(fixture / 'check.gd')],
            'variables': ['argc', 'argv[0]', 'argv[1]'],
            'patterns': [r'\(int\) argc = 5\b', r'\(char \*\) argv\[0\] = 0x[0-9a-fA-F]+ \"--headless\"',
                         r'\(char \*\) argv\[1\] = 0x[0-9a-fA-F]+ \"--path\"'],
            'stack': [r'Main::setup', r'\bmain\b']}


def lldb_quote(value: str | Path) -> str:
    return json.dumps(str(value).replace('\\', '/'), ensure_ascii=False)


def check_debug(text: str, config: dict, exit_code: int) -> None:
    if exit_code != 0 or 'Traceback (most recent' in text or 'stop reason = breakpoint' not in text:
        raise ValueError('Native debugger did not stop successfully at the requested breakpoint')
    # The compiler may move a breakpoint to the next executable source line.
    locations = [int(n) for n in re.findall(r'frame #0:[^\n]*' + re.escape(config['file'].name) + r':(\d+)', text)]
    if not any(config['line'] <= line <= config['line'] + 12 for line in locations):
        raise ValueError('Requested application source location was not reached')
    for pattern in [*config['patterns'], *config['stack']]:
        if not re.search(pattern, text):
            raise ValueError(f'Missing typed-local/stack evidence: {pattern}')


def validate(manifest: dict, executable: Path, directory: Path, lldb: Path, python_home: Path,
             artifacts: list[dict] | None = None) -> dict:
    # The caller may already have hashed these outputs immediately after linking.
    # Always independently rehash after runtime/debugger validation below.
    before = artifacts if artifacts is not None else common.output_artifacts(executable)
    fixture = Path(manifest['fixture_directory'])
    runtime_env = dict(os.environ)
    if manifest['name'] == 'blender':
        runtime_dir = Path(manifest['runtime_directory'])
        runtime_env['PATH'] = str(runtime_dir) + os.pathsep + runtime_env['PATH']
        runtime_env['BLENDER_SYSTEM_RESOURCES'] = str(runtime_dir / '4.5')
    runtime = []
    for index, case in enumerate(functional_cases(manifest['name'], fixture, directory)):
        command = [str(executable), *case['arguments']]
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8',
                                errors='replace', timeout=90, check=False, env=runtime_env)
        log = directory / f'runtime-{index}.log'
        log.write_text(f'EXIT: {result.returncode}\n' + result.stdout + '\nSTDERR:\n' + result.stderr, encoding='utf-8')
        if (result.returncode != case['exit_code']
                or ('stdout' in case and result.stdout != case['stdout'])
                or ('stdout_contains' in case and case['stdout_contains'] not in result.stdout)
                or ('stderr_contains' in case and case['stderr_contains'] not in result.stderr)
                or ('stderr_forbidden' in case and case['stderr_forbidden'] in result.stderr)):
            raise ValueError(f'Functional validation failed: {log}')
        runtime.append({'command': command, 'exit_code': result.returncode, 'log': str(log),
                        'stdout': result.stdout, 'stderr': result.stderr, 'expected': case})
        if 'run_output' in case:
            output = Path(case['run_output'])
            child = subprocess.run([str(output)], capture_output=True, timeout=30)
            if child.returncode != case['output_exit_code']:
                raise ValueError(f'Executable produced by LLD failed: {child.returncode}')
            runtime[-1]['linked_program'] = {'artifact': common.record(output), 'exit_code': child.returncode}
    config = debug_config(manifest['name'], Path(manifest['source']['directory']), fixture)
    commands = ['settings set auto-confirm true', 'target create ' + lldb_quote(executable),
                f'breakpoint set --file {lldb_quote(config["file"])} --line {config["line"]}',
                'run ' + ' '.join(lldb_quote(a) for a in config['arguments']),
                'thread backtrace', 'frame variable --show-types ' + ' '.join(config['variables']), 'quit']
    script = directory / 'debug.lldb'
    script.write_text('\n'.join(commands) + '\n', encoding='utf-8')
    env = dict(runtime_env)
    env.update(PYTHONHOME=str(python_home), LLDB_USE_NATIVE_PDB_READER='1')
    env['PATH'] = str(python_home) + os.pathsep + env['PATH']
    result = subprocess.run([str(lldb), '--batch', '-s', str(script)], capture_output=True,
                            text=True, encoding='utf-8', errors='replace', timeout=120, env=env)
    text = result.stdout + result.stderr
    (directory / 'debug.log').write_text(text, encoding='utf-8')
    check_debug(text, config, result.returncode)
    after = common.output_artifacts(executable)
    if before != after:
        raise ValueError('Measured artifacts changed during validation')
    return {'passed': True, 'artifacts': before, 'runtime': runtime,
            'debug': {'passed': True, 'log': str(directory / 'debug.log'),
                      'source': str(config['file']), 'line': config['line'],
                      'typed_locals': config['variables'], 'required_patterns': config['patterns'],
                      'required_stack': config['stack'], 'exit_code': result.returncode}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('executable', type=Path)
    parser.add_argument('--lldb', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8\bin\lldb.exe'))
    parser.add_argument('--python-home', type=Path, required=True)
    args = parser.parse_args()
    result = validate(json.loads(args.manifest.read_text()), args.executable, args.executable.parent, args.lldb, args.python_home)
    save_json(args.executable.parent / 'validation.json', result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
