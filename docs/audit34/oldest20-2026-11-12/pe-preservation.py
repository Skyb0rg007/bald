#!/usr/bin/env python3
"""Independent GNU PE import chronology and delay-library preservation controls."""
import argparse
import json
import os
import pathlib
import shlex
import struct
import subprocess

REF = '/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld'
CC = 'x86_64-w64-mingw32-gcc'
AR = 'x86_64-w64-mingw32-ar'


def run(args, root, *, allow=False, stdin=None, timeout=60):
    result = subprocess.run(args, cwd=root, input=stdin, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout,
                            env={**os.environ, 'BALD_CACHE': '0', 'WINEDLLOVERRIDES': 'winedbg.exe=d'})
    if result.returncode and not allow:
        raise RuntimeError(f'{args!r}: rc={result.returncode}\n{result.stdout}\n{result.stderr}')
    return result


def sections(image):
    data = image.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional = struct.unpack_from('<H', data, pe + 20)[0]
    out = {}
    for i in range(count):
        at = pe + 24 + optional + 40 * i
        name = data[at:at + 8].rstrip(b'\0').decode()
        out[name] = struct.unpack_from('<I', data, at + 36)[0]
    return out


def imported(image, root):
    text = run(['llvm-readobj', '--coff-imports', str(image)], root).stdout
    return any(line.strip().startswith('Symbol: s ') for line in text.splitlines())


def driver_args(root, args):
    text = run([CC, '-###', *args], root).stderr
    words = shlex.split(next(line for line in text.splitlines() if 'collect2' in line))
    kept = []
    skip = False
    for word in words[1:]:
        if skip:
            skip = False
        elif word == '-plugin':
            skip = True
        elif not word.startswith('-plugin-opt'):
            kept.append(word)
    return kept


def prepare(root):
    root.mkdir(parents=True, exist_ok=True)
    sources = {
        'data.c': '__declspec(dllexport) int s[1] = {7};\n',
        'consumer.c': 'extern int s[]; int start(void) { return s[0]; }\n',
        'local.c': 'int s[1] = {5};\n',
        'delay.c': '__declspec(dllexport) int answer(int x) { return x + 41; }\n',
        'normal.c': '__declspec(dllexport) int regular(int x) { return x; }\n',
        'main.c': 'int answer(int); int regular(int); int main(void) { return answer(1) + regular(0); }\n',
        'normal-main.c': 'int regular(int); int main(void) { return regular(42); }\n',
    }
    for name, source in sources.items():
        (root / name).write_text(source)
        run([CC, '-O1', '-c', name], root)
    run([REF, '-shared', '-e', '0', 'data.o', '-o', 'data.dll', '--out-implib=libdata.a'], root)
    run([AR, 'rcs', 'liblocal.a', 'local.o'], root)
    run([CC, '-shared', 'delay.o', '-o', 'dlib.dll'], root)
    run([CC, '-shared', 'normal.o', '-o', 'normal.dll', '-Wl,--out-implib=libnormal.a'], root)
    (root / 'delay.def').write_text('LIBRARY dlib.dll\nEXPORTS\nanswer\n')
    run(['x86_64-w64-mingw32-dlltool', '-d', 'delay.def', '-y', 'libdelay.a'], root)
    run([AR, '-M'], root, stdin='CREATE libmixed.a\nADDLIB libnormal.a\nADDLIB libdelay.a\nSAVE\nEND\n')
    for name, files in [('separate', ['main.o', 'libnormal.a', 'libdelay.a']),
                        ('merged', ['main.o', 'libmixed.a']),
                        ('normal', ['normal-main.o', 'libnormal.a'])]:
        (root / (name + '-args.json')).write_text(json.dumps(driver_args(root, [*files, '-o', name + '.exe'])))


def check(root, binary, label, require):
    binary = binary.resolve()
    aliasdir = root / (label + '-bin')
    aliasdir.mkdir(exist_ok=True)
    linker = aliasdir / 'x86_64-w64-mingw32-ld'
    if linker.is_symlink():
        linker.unlink()
    linker.symlink_to(binary)
    checks = {}
    chronology = [(['liblocal.a', 'consumer.o', 'libdata.a'], True),
                  (['consumer.o', 'libdata.a', 'liblocal.a'], True),
                  (['consumer.o', 'liblocal.a', 'libdata.a'], False)]
    for i, (files, wanted) in enumerate(chronology):
        oracle = root / f'reference-chronology-{i}.exe'
        run([REF, '--disable-runtime-pseudo-reloc', '-e', 'start', *files, '-o', str(oracle)], root)
        assert imported(oracle, root) == wanted, (files, 'unexpected GNU reference')
        image = root / f'{label}-chronology-{i}.exe'
        result = run([str(linker), '--no-fork', '--disable-runtime-pseudo-reloc', '-e', 'start', *files, '-o', str(image)],
                     root, allow=True)
        got = imported(image, root) if result.returncode == 0 else None
        checks[f'chronology-{i}'] = {'files': files, 'expected_import_s': wanted,
                                    'linked': result.returncode == 0, 'import_s': got,
                                    'passed': result.returncode == 0 and got == wanted,
                                    'stderr': result.stderr}
    for name in ['separate', 'merged', 'normal']:
        args = json.loads((root / (name + '-args.json')).read_text())
        image = root / f'{label}-{name}.exe'
        args[args.index('-o') + 1] = str(image)
        result = run([str(binary), '--no-fork', *args], root, allow=True)
        fact = {'linked': result.returncode == 0, 'stderr': result.stderr, 'passed': False}
        if result.returncode == 0:
            chars = sections(image)
            runtime = run(['wine', str(image)], root, allow=True, timeout=45)
            read_only = '.idata' in chars and chars['.idata'] & 0x80000000 == 0
            delay_writable = '.didata' in chars and chars['.didata'] & 0x80000000 != 0
            fact.update({'sections': {key: hex(value) for key, value in chars.items()},
                         'exit': runtime.returncode, 'idata_read_only': read_only,
                         'didata_writable': delay_writable, 'runtime_stderr': runtime.stderr,
                         'passed': runtime.returncode == 42 and read_only and (name == 'normal' or delay_writable)})
        checks[name] = fact
    output = root / f'{label}-results.json'
    output.write_text(json.dumps(checks, indent=2))
    print(output)
    for name, fact in checks.items():
        print(name, fact['passed'], fact.get('exit'), fact.get('import_s'), flush=True)
    if require:
        assert all(fact['passed'] for fact in checks.values()), json.dumps(checks, indent=2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=pathlib.Path)
    parser.add_argument('--root', type=pathlib.Path, default=pathlib.Path('/tmp/oldest20-pe-preservation'))
    parser.add_argument('--label', default='candidate')
    parser.add_argument('--prepare', action='store_true')
    parser.add_argument('--require', action='store_true')
    args = parser.parse_args()
    if args.prepare:
        prepare(args.root)
    check(args.root, args.binary, args.label, args.require)


if __name__ == '__main__':
    main()
