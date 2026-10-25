#!/usr/bin/env python3
"""F276/F86-R1: exact stub identities, dependency slots and warm file edits."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    work = args.work or Path(tempfile.mkdtemp(prefix='bald-stub-contract-'))
    work.mkdir(parents=True, exist_ok=True)
    reference = reference_lld('wasm-ld')
    environment = dict(os.environ, RAYON_NUM_THREADS='1')
    environment.pop('BALD_CACHE', None)
    count = 0

    def run(argv):
        return subprocess.run(list(map(str, argv)), cwd=work, env=environment,
                              capture_output=True, timeout=180)

    def compile_object(stem, symbol, dependency=False):
        # C's universal character escape syntax does not permit ASCII VT.
        quoted = json.dumps(symbol, ensure_ascii=False).replace(r'\u000b', r'\013')
        source = work / (stem + '.c')
        source.write_text(('int f(void) __asm__(' + quoted + '); int f(void){return 7;}\n')
                          if dependency else ('extern int f(void) __asm__(' + quoted
                                              + '); int result(void){return f();}\n'))
        obj = source.with_suffix('.o')
        result = run(['clang', '--target=wasm32', '-c', source, '-o', obj])
        assert result.returncode == 0, result.stderr
        return obj

    js = '''const b=require('fs').readFileSync(process.argv[1]);const m=new WebAssembly.Module(b);
const imports=WebAssembly.Module.imports(m),env={};for(const i of imports)(env[i.module]??={})[i.name]=()=>42;
const e=new WebAssembly.Instance(m,env).exports;console.log(JSON.stringify({imports,
calls:Object.fromEntries(Object.entries(e).filter(([k,v])=>typeof v==='function').map(([k,v])=>[k,v()]))}));'''

    def case(label, symbol, stub_text, dependencies=(), archive=False, waive=False, activated=True):
        nonlocal count
        # Every arm reuses its output, input and policy paths across edits.
        obj = compile_object('root', symbol if activated else 'unused_host')
        if not activated:
            source = work / 'root.c'
            source.write_text('int result(void){return 42;}\n')
            result = run(['clang', '--target=wasm32', '-c', source, '-o', obj])
            assert result.returncode == 0, result.stderr
        providers = [compile_object('dep' + str(i), dep, True) for i, dep in enumerate(dependencies)]
        if archive and providers:
            lib = work / 'deps.a'
            lib.unlink(missing_ok=True)
            result = run(['llvm-ar', 'rcs', lib, *providers])
            assert result.returncode == 0, result.stderr
            providers = [lib]
        policy = work / 'host.stub'
        policy.write_text('#STUB\n' + stub_text + '\n', encoding='utf-8')
        flags = ['--no-entry', '--export=result', *(['--allow-undefined'] if waive else []),
                 obj, policy, *providers]
        expected = None
        for arm, linker, extra in [('reference', reference, []), ('candidate', binary, ['--incremental']),
                                   ('warm', binary, ['--incremental']), ('fresh', binary, ['--no-incremental'])]:
            output = work / ('candidate.wasm' if arm == 'warm' else arm + '.wasm')
            previous = output.read_bytes() if output.exists() else b'previous output'
            output.write_bytes(previous)
            result = run([linker, *extra, *flags, '-o', output])
            if result.returncode:
                assert output.read_bytes() == previous, (label, arm, 'changed rejected output')
                actual = None
            else:
                result = run(['node', '-e', js, output])
                assert result.returncode == 0, (label, arm, result.stderr)
                actual = json.loads(result.stdout)
                assert actual['calls']['result'] == 42, (label, arm, actual)
                if activated:
                    assert actual['imports'] == [{'module': 'env', 'name': symbol, 'kind': 'function'}], actual
            if arm == 'reference':
                expected = actual
            else:
                assert actual == expected, (label, arm, actual, expected, result.stderr)
        count += 1

    for char in ('\u00a0', '\u2003', '\u0085'):
        for leading, trailing in ((True, False), (False, True), (True, True)):
            def pad(name):
                return (char if leading else '') + name + (char if trailing else '')
            for symbol in ('imp', pad('imp')):
                case('unicode-import', symbol, pad('imp'))
            for archive in (False, True):
                case('unicode-dependency', 'imp', 'imp: ' + pad('dep'), ('dep', pad('dep')), archive)
    for char in (' ', '\t', '\v', '\f', '\r'):
        case('record-ascii-padding', 'imp', char + 'imp' + char)
        case('field-padding', 'imp', 'imp: ' + char + 'dep' + char, ('dep',), True)
        if char != ' ':
            case('exact-ascii-dependency', 'imp', 'imp: ' + char + 'dep,', (char + 'dep',), True)
            case('interior-ascii-dependency', 'imp', 'imp: dep' + char + ',plain', ('dep' + char, 'plain'), True)
            for symbol in ('imp', 'imp' + char):
                case('symbol-before-colon', symbol, 'imp' + char + ': dep', ('dep',), True)
    for dep in ('', 'dep', 'dep,', 'dep,dep', ',', ',dep', 'dep,,dep', 'dep, ,dep'):
        for waive in (False, True):
            for activated in (False, True):
                case('empty-dependency-slots', 'imp', 'imp:' + dep, ('dep',), True, waive, activated)
    # With input bytes fixed, alternate only the stub file's dependency and authorization.
    for stub in ('imp: dep', 'imp: ,dep', 'imp: dep,', 'other: dep', 'imp: dep'):
        case('stub-only-edits', 'imp', stub, ('dep',), True)
    print(f'{count} stub cases: reference, incremental, warm and fresh links agree')


if __name__ == '__main__':
    main()
