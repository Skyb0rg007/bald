"""SPARC INSERT RELRO references/runtime: BINARY FRESH_DIR [--baseline]."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

binary, root = (Path(arg).resolve() for arg in sys.argv[1:3])
preparing = '--baseline' in sys.argv[3:]
root.mkdir(parents=True, exist_ok=False)
records = Path(__file__).resolve().parent
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
binary_sha = sha(binary)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')
gnu = Path('/workspace/.bald-tools/cross-binutils-2.44/usr/bin/sparc64-linux-gnu-ld.bfd')
loader = Path('/workspace/tooling/open53-dso-runtime/usr/sparc64-linux-gnu/lib64/ld-linux.so.2')
assert loader.is_file()
(root / 'ld').symlink_to(binary)

def run(command):
    command = list(command)
    if str(command[0]) == str(root / 'ld'):
        command[1:1] = ['--no-fork', '--threads=1']
    return subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=60)

for name in ['probe.s', 'nativeplt.c', 'pieprobe.c', 'start.c', 'data.c', 'other.c']:
    shutil.copy2(records / name, root / name)
    if name.endswith('.s'):
        command = ['llvm-mc', '-filetype=obj', '-triple', 'sparc64-linux-gnu', name, '-o', name[:-2] + '.o']
    else:
        command = ['clang', '--target=sparc64-linux-gnu', '-fPIC', '-O1', '-ffreestanding']
        if name not in ['nativeplt.c', 'pieprobe.c']:
            command += ['-fno-stack-protector', '-fno-asynchronous-unwind-tables']
        command += ['-c', name, '-o', name[:-2] + '.o']
    result = run(command)
    assert result.returncode == 0, (command, result.stderr)


def facts(image):
    data = image.read_bytes()
    endian = '>' if data[5] == 2 else '<'
    phoff = struct.unpack_from(endian + 'Q', data, 32)[0]
    phents, phnum = struct.unpack_from(endian + 'HH', data, 54)
    shoff = struct.unpack_from(endian + 'Q', data, 40)[0]
    shents, shnum, shstr = struct.unpack_from(endian + 'HHH', data, 58)
    sections = [struct.unpack_from(endian + 'IIQQQQIIQQ', data, shoff + i * shents) for i in range(shnum)]
    strings = sections[shstr]
    names = data[strings[4]:strings[4] + strings[5]]
    sections = {names[row[0]:].split(b'\0')[0].decode(): row for row in sections}
    relro = [struct.unpack_from(endian + 'IIQQQQQQ', data, phoff + i * phents) for i in range(phnum)
             if struct.unpack_from(endian + 'I', data, phoff + i * phents)[0] == 0x6474e552]
    address = sections['.w'][3]
    return {'w': address,
            'protected': any((row[3] & ~8191) <= address < ((row[3] + row[6]) & ~8191) for row in relro),
            'relro': [[row[3], row[3] + row[6]] for row in relro],
            'sections': {name: [row[3], row[5], row[2]] for name, row in sections.items()
                         if name in ['.w', '.got', '.data.rel.ro', '.plt', '.iplt', '.dynamic', '.data']},
            'output_sha256': sha(image)}


matrix = []
for now in [False, True]:
    for kind, flags, obj in [('static', ['-static'], 'probe.o'), ('dynamic', [], 'probe.o'),
                             ('pie', ['-pie'], 'pieprobe.o'), ('shared-real-plt', ['-shared'], 'nativeplt.o')]:
        for anchor in ['.data.rel.ro', '.dynamic', '.got', '.plt', '.iplt', '.data']:
            for side in ['BEFORE', 'AFTER']:
                tag = f'{now}-{kind}-{anchor[1:]}-{side}'
                script = root / (tag + '.ld')
                script.write_text(f'SECTIONS {{ .w : {{ KEEP(*(.wtab)) }} }} INSERT {side} {anchor};\n')
                implementations = {}
                for label, linker in [('GNU', gnu), ('candidate', root / 'ld')]:
                    image = root / (tag + '-' + label)
                    command = [linker, *flags, *(['-z', 'now'] if now else []), obj, '-T', script.name, '-o', image.name]
                    result = run(command)
                    assert result.returncode == 0, (command, result.stderr)
                    implementations[label] = facts(image)
                known_neighbor = now and anchor == '.plt' and side == 'BEFORE'
                selected_failure = (not now and anchor == '.got' and side == 'AFTER'
                                    or now and anchor == '.data' and side == 'BEFORE')
                matches = implementations['GNU']['protected'] == implementations['candidate']['protected']
                assert matches == (not (known_neighbor or preparing and selected_failure)), (tag, implementations)
                matrix.append({'now': now, 'kind': kind, 'anchor': anchor, 'side': side,
                               'matches_reference': matches, 'known_unchanged_neighbor': known_neighbor,
                               'selected_fix_scenario': selected_failure, 'implementations': implementations})

runtime = []
for label, linker in [('GNU', gnu), ('candidate', root / 'ld')]:
    library = root / (label + '-lib')
    library.mkdir()
    result = run([linker, '-shared', '-soname', 'libother.so', 'other.o', '-o', library / 'libother.so'])
    assert result.returncode == 0, result.stderr
    for now in [False, True]:
        script = root / ('runtime-' + str(now) + '.ld')
        script.write_text('SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT '
                          + ('BEFORE .data;\n' if now else 'AFTER .got;\n'))
        for pie in [False, True]:
            image = root / f'runtime-{label}-{now}-{pie}'
            command = [linker, '-pie' if pie else '-no-pie', *(['-z', 'now'] if now else []),
                       '--dynamic-linker=/lib64/ld-linux.so.2', 'start.o', 'data.o', library / 'libother.so',
                       '-T', script.name, '-o', image.name]
            result = run(command)
            assert result.returncode == 0, (command, result.stderr)
            command = ['qemu-sparc64-static', loader, '--library-path', library, image]
            result = run(command)
            expected = -11 if preparing and label == 'candidate' else 18
            assert result.returncode == expected, (command, result.returncode, result.stderr)
            assert not result.stdout and not result.stderr, (command, result.stdout, result.stderr)
            runtime.append({'implementation': label, 'now': now, 'pie': pie,
                            'exit': result.returncode, 'expected_exit': expected,
                            'output_sha256': sha(image), 'command': list(map(str, command))})

assert sha(binary) == binary_sha
report = {'process_policy': 'Bald --no-fork --threads=1; RAYON_NUM_THREADS=1; every subprocess timeout60s. Reference argv and functional assertions unchanged.', 'subprocess_timeout_seconds': 60, 'status': 'baseline-verified' if preparing else 'passed', 'binary': str(binary),
          'binary_sha256': binary_sha, 'reference': str(gnu), 'reference_sha256': sha(gnu),
          'reference_version': run([gnu, '--version']).stdout.decode().splitlines()[0],
          'structural_rows': len(matrix), 'structural_matches': sum(row['matches_reference'] for row in matrix),
          'known_unchanged_neighbor_rows': 4, 'matrix': matrix, 'runtime': runtime,
          'runtime_rows': len(runtime), 'input_sha256': {name: sha(root / name) for name in
              ['probe.s', 'probe.o', 'nativeplt.c', 'nativeplt.o', 'pieprobe.c', 'pieprobe.o', 'start.c', 'start.o', 'data.c', 'data.o', 'other.c', 'other.o']},
          'boundary': 'Selected lazy AFTER.got and eager BEFORE.data bugs; eager BEFORE.plt retains a pre-existing separate RX placement mismatch. Runtime uses installed SPARC glibc2.41 loader with freestanding library/program; no claim of a glibc2.39 run.'}
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(report['status'], report['structural_matches'], '/', report['structural_rows'], 'structural rows;', report['runtime_rows'], 'runtime checks')
