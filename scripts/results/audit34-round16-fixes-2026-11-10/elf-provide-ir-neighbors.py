#!/usr/bin/env python3
"""Reference-qualified GCC LTO positional PROVIDE neighbors (six cases)."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('--bald', required=True, type=Path)
parser.add_argument('--reference-ld', type=Path, default=Path('/usr/bin/ld'))
args = parser.parse_args()

def run(command, directory):
    print('$', shlex.join(map(str, command)), flush=True)
    result = subprocess.run(command, cwd=directory, env={**os.environ, 'BALD_CACHE': '0'}, capture_output=True, text=True)
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    return result.stdout

with tempfile.TemporaryDirectory(prefix='bald-ir-provide-neighbors-') as temporary:
    root = Path(temporary)
    for side, linker in [('reference', args.reference_ld), ('bald', args.bald)]:
        (root / side).mkdir()
        (root / side / 'ld').symlink_to(linker.resolve())
    sources = {
        'main.c': '#include <stdio.h>\nextern void p1(void); int main(void){puts("main");p1();return 0;}\n',
        'o0.c': '#include <stdio.h>\nvoid t0(void){puts("t0@o0");}\n',
        'helper.c': 'void helper(void){}\n',
        'hook.c': '#include <stdio.h>\n__attribute__((constructor)) static void ctor(void){puts("ctor hook");} void p1(void){puts("p1@hook");}\n',
    }
    for name, text in sources.items():
        (root / name).write_text(text)
    for flags, source, output in [([], 'main.c', 'main.o'), ([], 'hook.c', 'hook.o'), (['-flto'], 'o0.c', 'o0-ir.o'), ([], 'o0.c', 'o0-native.o'), (['-flto'], 'helper.c', 'helper.o')]:
        run(['gcc', '-O1', *flags, '-c', source, '-o', output], root)
    run(['ar', 'rcs', 'libhook.a', 'helper.o', 'hook.o'], root)
    for script in ['plain', 'guarded']:
        (root / 'defaults.ld').write_text('PROVIDE(p1 = t0);\n' if script == 'plain' else 'PROVIDE(p1 = DEFINED(p1) ? p1 : t0);\n')
        cases = [('ir-before', ['main.o', 'o0-ir.o', '-Wl,defaults.ld', 'libhook.a']), ('native-before', ['main.o', 'o0-native.o', '-Wl,defaults.ld', 'libhook.a'])]
        if script == 'guarded':
            cases += [('ir-after', ['main.o', '-Wl,defaults.ld', 'o0-ir.o', 'libhook.a']), ('ir-after-archive', ['main.o', '-Wl,defaults.ld', 'libhook.a', 'o0-ir.o'])]
        for tag, inputs in cases:
            expected = 'ctor hook\nmain\np1@hook\n' if tag.startswith('ir-after') else 'main\nt0@o0\n'
            for side in ['reference', 'bald']:
                image = root / f'{script}-{tag}-{side}'
                run(['gcc', f'-B{root / side}/', '-O1', '-flto', *inputs, '-o', str(image)], root)
                actual = run([str(image)], root)
                print(script, tag, side, repr(actual), flush=True)
                assert actual == expected, (script, tag, side, actual, expected)
    print('PASS: six cases match GNU ld; plain late-IR variants excluded because GNU ld reference segfaults.')
