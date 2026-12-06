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
    if name == 'zstd':
        if directory is None:
            raise ValueError('zstd validation needs an independent output directory')
        sample = fixture / 'sample.txt'
        packed = directory / 'sample.txt.zst'
        return [{'arguments': ['-q', '-19', '-T2', '-f', str(sample), '-o', str(packed)], 'exit_code': 0},
                {'arguments': ['-q', '-d', '-c', str(packed)], 'exit_code': 0,
                 'stdout': sample.read_text(encoding='utf-8')},
                {'arguments': ['-q', '-t', str(fixture / 'corrupt.zst')], 'exit_code': 1}]
    if name == 'cpython':
        # python.exe runs the measured python313.dll copied beside it.
        return [{'arguments': ['-s', str(fixture / 'check.py')], 'exit_code': 0,
                 'stdout': 'BALD_CPYTHON_OK: 42\n', 'stderr_forbidden': 'Traceback'},
                {'arguments': ['-s', '-c', 'import sys; sys.exit(7)'], 'exit_code': 7}]
    if name == 'curl':
        # curl.exe runs the measured libcurl.dll copied beside it.
        message = fixture / 'message.txt'
        url = message.as_uri()
        return [{'arguments': ['--version'], 'exit_code': 0, 'stdout_contains': 'Schannel'},
                {'arguments': ['-s', '-S', url], 'exit_code': 0,
                 'stdout': message.read_text(encoding='utf-8')},
                {'arguments': ['-s', (fixture / 'missing.txt').as_uri()], 'exit_code': 37}]
    if name == 'uv':
        if directory is None:
            raise ValueError('uv validation needs an independent output directory')
        return [{'arguments': ['--version'], 'exit_code': 0, 'stdout_contains': 'uv 0.13.13'},
                {'arguments': ['cache', 'dir', '--cache-dir', str(directory / 'uv-cache')], 'exit_code': 0,
                 'stdout_contains': 'uv-cache'},
                {'arguments': ['definitely-not-a-command'], 'exit_code': 2,
                 'stderr_contains': 'unrecognized subcommand'}]
    if name == 'cmake':
        return [{'arguments': ['--version'], 'exit_code': 0, 'stdout_contains': 'cmake version 3.31.12'},
                {'arguments': ['-P', str(fixture / 'check.cmake')], 'exit_code': 0,
                 'stdout_contains': 'BALD_CMAKE_OK:42'},
                {'arguments': ['-E', 'not-a-command'], 'exit_code': 1}]
    if name == 'duckdb':
        return [{'arguments': ['-list', '-noheader', '-c', 'select 40 + 2'], 'exit_code': 0, 'stdout': '42\n'},
                {'arguments': ['-list', '-noheader', '-c',
                               # count is built in; sum lives in the skipped core_functions extension.
                               "select count(*) from range(12) t(i) where regexp_matches(i::varchar, '^[0-9]$')"],
                 'exit_code': 0, 'stdout': '10\n'},
                {'arguments': ['-c', 'select * from missing_table'], 'exit_code': 1,
                 'stderr_contains': 'Catalog Error'}]
    raise ValueError(f'No validation adapter for {name}')


def debug_config(name: str, source: Path, fixture: Path) -> dict:
    relative = {'sqlite': 'shell.c', 'ripgrep': 'crates/core/main.rs', 'godot': 'main/main.cpp',
                'clang': 'clang/tools/driver/driver.cpp', 'lld': 'lld/tools/lld/lld.cpp',
                'blender': 'source/creator/creator.cc', 'zstd': 'programs/zstdcli.c',
                'cpython': 'Python/pythonrun.c', 'curl': 'lib/transfer.c',
                'uv': 'crates/uv/src/commands/cache_dir.rs', 'cmake': 'Source/cmakemain.cxx',
                'duckdb': 'tools/shell/shell.cpp'}[name]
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
    if name == 'zstd':
        # Optimized main keeps no stable locals; a callee's parameters at entry do.
        path = source / 'programs/fileio.c'
        lines = path.read_text(encoding='utf-8').splitlines()
        start = next(i for i, text in enumerate(lines) if text.startswith('int FIO_compressFilename('))
        line = next(i + 1 for i in range(start, len(lines)) if 'cRess_t ress = FIO_createCResources(' in lines[i])
        return {'file': path, 'line': line,
                # Beside, not inside, the recorded fixture directory.
                'arguments': ['-q', '-19', '-f', str(fixture / 'sample.txt'), '-o', str(fixture.parent / 'zstd-debug.zst')],
                'variables': ['compressionLevel', 'srcFileName', 'prefs->overwrite'],
                'patterns': [r'\(int\) compressionLevel = 19\b',
                             r'\(const char \*\) srcFileName = 0x[0-9a-fA-F]+ "[^"]*sample\.txt"',
                             r'\(int\) prefs->overwrite = 1\b'],
                'stack': [r'FIO_compressFilename\b', r'\bmain\b']}
    if name == 'cmake':
        start = next(i for i, text in enumerate(lines) if text.startswith('int do_command('))
        line = next(i + 1 for i in range(start, len(lines)) if 'args.reserve(ac - 1);' in lines[i])
        return {'file': path, 'line': line, 'arguments': ['-E', 'echo', 'bald'],
                'variables': ['ac', 'av[1]'],
                'patterns': [r'\(int\) ac = 4\b', r'\(const char \*const\) av\[1\] = 0x[0-9a-fA-F]+ "-E"'],
                'stack': [r'\bdo_command\b', r'\bmain\b']}
    if name == 'duckdb':
        start = next(i for i, text in enumerate(lines) if text.startswith('int ShellState::RunInitialCommand('))
        line = next(i + 1 for i in range(start, len(lines)) if 'int rc = 0;' in lines[i])
        return {'file': path, 'line': line, 'arguments': ['-list', '-noheader', '-c', 'select 40 + 2'],
                'variables': ['sql', 'this->mode'],
                'patterns': [r'\(const char \*\) sql = 0x[0-9a-fA-F]+ "select 40 \+ 2"',
                             r'\((?:duckdb_shell::)?RenderMode\) this->mode = LIST\b'],
                'stack': [r'ShellState::RunInitialCommand\b', r'\bw?main\b']}
    if name == 'uv':
        line = next(i + 1 for i, text in enumerate(lines) if text.strip() == 'writeln!(')
        return {'file': path, 'line': line,
                'arguments': ['cache', 'dir', '--cache-dir', str(fixture.parent / 'uv-debug-cache')],
                # Optimized Rust keeps none of these locals: check the merged
                # enum type record and its variants instead.
                'variables': [], 'commands': ['type lookup uv_command_support::printer::Printer'],
                'patterns': [r'enum Printer \{[^}]*\n\s*Silent,\s*Quiet,\s*Default,\s*Verbose,\s*NoProgress\s*\}'],
                'stack': [r'uv::commands::cache_dir::cache_dir\b', r'uv::run\b']}
    if name == 'curl':
        # In libcurl.dll: every transfer of the easy handle passes here.
        start = next(i for i, text in enumerate(lines) if text.startswith('CURLcode Curl_pretransfer('))
        line = next(i + 1 for i in range(start, len(lines)) if 'data->state.retrycount = 0;' in lines[i])
        return {'file': path, 'line': line, 'arguments': ['-s', (fixture / 'message.txt').as_uri()],
                'variables': ['data->magic'],
                'patterns': [r'\((?:uint32_t|unsigned int)\) data->magic = 3235830701\b'],
                'stack': [r'Curl_pretransfer\b', r'curl_easy_perform\b', r'curl\.exe`']}
    if name == 'cpython':
        # In python313.dll, reached from python.exe -c through pymain_run_command.
        start = next(i for i, text in enumerate(lines) if text.startswith('_PyRun_SimpleString('))
        line = next(i + 1 for i in range(start, len(lines)) if 'PyImport_AddModuleRef("__main__")' in lines[i])
        return {'file': path, 'line': line, 'arguments': ['-s', '-c', 'print(6*7)'],
                'variables': ['command', 'flags->cf_flags'],
                # pymain_run_command appends a newline to the -c source.
                'patterns': [r'\(const char \*\) command = 0x[0-9a-fA-F]+ "print\(6\*7\)\\n"',
                             r'\(int\) flags->cf_flags = 2048\b'],
                'stack': [r'_PyRun_SimpleString\b', r'pymain_run_python\b', r'python\.exe`']}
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
    if manifest['name'] == 'cmake':
        # A build-tree CMake finds its Modules through this marker above its
        # directory; the copied image has no install tree of its own.
        marker = executable.parent.parent / 'CMakeFiles/CMakeSourceDir.txt'
        marker.parent.mkdir(exist_ok=True)
        marker.write_text(manifest['source']['directory'].replace('\\', '/') + '\n', encoding='utf-8')
    # A linked DLL runs and is debugged through its host program, copied
    # beside it so the loader picks the measured DLL by name.
    program = executable
    if 'host' in manifest:
        program = executable.parent / Path(manifest['host']['executable']).name
        runtime_env.update(manifest['host'].get('environment', {}))
    runtime = []
    for index, case in enumerate(functional_cases(manifest['name'], fixture, directory)):
        command = [str(program), *case['arguments']]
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
    commands = ['settings set auto-confirm true', 'target create ' + lldb_quote(program),
                f'breakpoint set --file {lldb_quote(config["file"])} --line {config["line"]}',
                'run ' + ' '.join(lldb_quote(a) for a in config['arguments']), 'thread backtrace']
    if config['variables']:
        commands.append('frame variable --show-types ' + ' '.join(config['variables']))
    # Optimized code can keep no typed local; type records still prove the PDB.
    commands += [*config.get('commands', []), 'quit']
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
