"""Verify selective stripping leaves independently readable DWARF dependency graphs."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(__doc__)
p.add_argument('binary', type=Path)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
binary = str(a.binary.resolve())
rows = []
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    (d / 'unit.c').write_text('struct S { int x; }; int f(int x) { if (x) return x+3; return 7; }\nint main(void) { struct S s = { 2 }; return f(s.x); }\n')
    def run(args):
        r = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0'), capture_output=True, text=True)
        assert r.returncode == 0, (args, r.stdout, r.stderr)
        return r.stdout
    for version in range(2, 6):
        for compressed in [False, True]:
            for partial in [False, True]:
                run(['clang', '-c', '-O2', '-g', '-ffunction-sections', '-fdebug-macro', f'-gdwarf-{version}', *(['-gz=zlib'] if compressed else []), 'unit.c', '-o', 'unit.o'])
                if partial:
                    run([binary, '--no-fork', '-r', 'unit.o', '-o', 'partial.o'])
                source = 'partial.o' if partial else 'unit.o'
                for strip in ['keep', 'gdb', 'all']:
                    flags = {'keep': [], 'gdb': ['--strip-debug-gdb'], 'all': ['--strip-debug']}[strip]
                    run([binary, '--no-fork', '-e', 'main', source, *flags, '-o', 'out'])
                    verified = run(['llvm-dwarfdump', '--verify', 'out'])
                    info = run(['llvm-dwarfdump', '--debug-info', '--debug-line', 'out'])
                    assert ('DW_TAG_compile_unit' in info) == (strip != 'all'), info
                    if strip != 'all':
                        assert 'unit.c' in info and '"main"' in info, info
                    rows.append(dict(version=version, compressed=compressed, partial=partial, strip=strip, verify=verified))
    for variant, extra in [('dwarf64',['-gdwarf-5','-gdwarf64']), ('split',['-gdwarf-5','-gsplit-dwarf']), ('types',['-gdwarf-4','-fdebug-types-section']), ('legacy',['-gdwarf-5'])]:
        run(['clang','-c','-O2','-g',*extra,'unit.c','-o','unit.o'])
        if variant == 'legacy':
            run(['objcopy','--compress-debug-sections=zlib-gnu','unit.o'])
        for partial in [False,True]:
            if partial:
                run([binary,'--no-fork','-r','unit.o','-o','partial.o'])
            run([binary,'--no-fork','-e','main','partial.o' if partial else 'unit.o','--strip-debug-gdb','-o','out'])
            verified = run(['llvm-dwarfdump','--verify','out'])
            info = run(['llvm-dwarfdump','--debug-info','out'])
            assert 'DW_TAG_' in info
            if variant == 'split':
                verified += run(['llvm-dwarfdump','--verify','unit.dwo'])
            rows.append(dict(variant=variant,partial=partial,verify=verified))
    for step, version in enumerate([4,5,5,4]):
        (d/'unit.c').write_text(f'int main(void) {{ return {step}; }}\n')
        run(['clang','-c','-g',f'-gdwarf-{version}','unit.c','-o','unit.o'])
        flags = ['--no-fork','--threads=1','--stats','--incremental','-e','main','--strip-debug-gdb','unit.o']
        result = subprocess.run([binary,*flags,'-o','warm'],cwd=d,env=dict(os.environ,BALD_CACHE=str(d/'cache')),capture_output=True,text=True)
        assert result.returncode == 0, result.stderr
        run([binary,*flags,'-o','fresh'])
        assert (d/'warm').read_bytes() == (d/'fresh').read_bytes()
        verified = run(['llvm-dwarfdump','--verify','warm'])
        rows.append(dict(step=step,version=version,route='patch' if 'patch-link:' in result.stderr else 'full',verify=verified))
    for version in [2,4,5]:
        (d/'unit.c').write_text('int f(int x) { return x+3; } int main(void) { return f(2); }\n')
        run(['clang','-c','-O2','-g',f'-gdwarf-{version}','-ffunction-sections','unit.c','-o','unit.o'])
        run([binary,'--no-fork','-e','main','--strip-debug-gdb','--separate-debug-file=out.debug','unit.o','-o','out'])
        verified = run(['llvm-dwarfdump','--verify','out.debug'])
        info = run(['llvm-dwarfdump','--debug-info','out.debug'])
        assert 'DW_TAG_compile_unit' in info and '"main"' in info
        rows.append(dict(variant='separate-debug',version=version,verify=verified))
    for version in range(2,6):
        run(['clang','-c','-O2','-g',f'-gdwarf-{version}','-ffunction-sections','unit.c','-o','unit.o'])
        run(['ld','-e','main','unit.o','-o','gnu'])
        verified = run(['llvm-dwarfdump','--verify','gnu'])
        info = run(['llvm-dwarfdump','--debug-info','gnu'])
        assert 'DW_TAG_compile_unit' in info and '"main"' in info
        rows.append(dict(variant='gnu-unstripped-reference',version=version,verify=verified))
    # Supplementary-object identity is required by DW_FORM_*_sup consumers.
    (d/'sup.s').write_text('.section .debug_sup,""\n.short 5\n.byte 0\n.asciz "supplement.debug"\n.uleb128 0\n.text\n.globl main\nmain: ret\n')
    run(['clang','-c','sup.s','-o','sup.o'])
    run([binary,'--no-fork','--strip-debug-gdb','-e','main','sup.o','-o','sup'])
    run(['objcopy','--dump-section','.debug_sup=original.sup','sup.o'])
    run(['objcopy','--dump-section','.debug_sup=retained.sup','sup'])
    assert (d/'original.sup').read_bytes() == (d/'retained.sup').read_bytes()
    rows.append(dict(variant='supplementary-identity',bytes_preserved=True))
a.output.write_text(json.dumps(rows, indent=2) + '\n')
print(f'{len(rows)} DWARF reader checks passed')
