#!/usr/bin/env python3
"""Pinned, matched PE instruction controls with independently decoded facts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess

from bench_env import controlled_environment
from reference_lld import reference_lld_dir


def run(command, root, env):
    result = subprocess.run([str(x) for x in command], cwd=root, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError(str(command) + '\n' + result.stderr.decode(errors='replace'))
    return result


def facts(path, case):
    sections = subprocess.check_output(['llvm-readobj', '--sections', path], text=True)
    assert 'Name: .text' in sections
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    entry = struct.unpack_from('<I', data, pe + 40)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    table = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
    for i in range(count):
        size, rva, rawsize, raw = struct.unpack_from('<4I', data, table + i * 40 + 8)
        if rva <= entry < rva + max(size, rawsize):
            at = raw + entry - rva
            assert data[at:at + (1 if case == 'imports' else 6)] == (b'\xc3' if case == 'imports' else bytes.fromhex('b82a000000c3'))
            break
    else: raise AssertionError('entry has no backed section')
    imports = subprocess.check_output(['llvm-readobj', '--coff-imports', path], text=True)
    symbols = re.findall(r'^\s*Symbol: (f\d+) ', imports, re.M)
    assert len(symbols) == (128 if case == 'imports' else 0), (case, symbols)
    if case == 'dll':
        exports = subprocess.check_output(['llvm-readobj', '--coff-exports', path], text=True)
        assert len(re.findall(r'^\s*Name: f\d+$', exports, re.M)) == 256
    return {'functions_imported': len(symbols), 'functions_exported': 256 if case == 'dll' else 0}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('baseline', type=Path)
    p.add_argument('candidate', type=Path)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--samples', type=int, default=7)
    p.add_argument('--cpu', type=int, default=min(os.sched_getaffinity(0)))
    p.add_argument('--gnu', action='store_true', help='include the GNU PE personality')
    a = p.parse_args()
    modes = ('ld', 'ld.lld', 'lld-link') if a.gnu else ('ld.lld', 'lld-link')
    os.sched_setaffinity(0, {a.cpu})
    root = a.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    binaries = {'baseline': a.baseline.resolve(), 'candidate': a.candidate.resolve()}
    report = {'cpu': a.cpu, 'counter': 'instructions:u', 'samples': a.samples,
              'artifacts': {n: {'path': str(b), 'sha256': hashlib.sha256(b.read_bytes()).hexdigest()} for n, b in binaries.items()},
              'environment': {k: env.get(k) for k in ('BALD_CACHE','LD_PRELOAD','MALLOC_CONF','LANG','LC_ALL','TZ')}, 'rows': []}
    drivers = {}
    for arm, binary in binaries.items():
        folder = root / arm
        folder.mkdir(exist_ok=True)
        drivers[arm] = {}
        for mode in modes:
            driver = folder / mode
            if driver.is_symlink():
                driver.unlink()
            driver.symlink_to(binary)
            drivers[arm][mode] = driver
    for arch, triple, emulation in [('x64', 'x86_64-windows-gnu', 'i386pep'), ('x86', 'i686-windows-gnu', 'i386pe')]:
        folder = root / arch
        folder.mkdir(exist_ok=True)
        prefix = '_' if arch == 'x86' else ''
        source = folder / 'ordinary.s'
        source.write_text('.text\n.globl '+prefix+'mainCRTStartup\n'+prefix+'mainCRTStartup: movl $42,%eax\nret\n'+''.join(f'.globl {prefix}f{i}\n{prefix}f{i}: movl ${i},%eax\nret\n' for i in range(256)))
        ordinary = folder / 'ordinary.obj'
        run(['llvm-mc', '-triple='+triple, '-filetype=obj', source, '-o', ordinary], root, env)
        definition = folder / 'provider.def'
        definition.write_text('LIBRARY provider.dll\nEXPORTS\n'+'\n'.join('f'+str(i) for i in range(128))+'\n')
        lib = folder / 'provider.lib'
        run(['llvm-lib', '/machine:'+('x86' if arch=='x86' else 'x64'), '/def:'+str(definition), '/out:'+str(lib)], root, env)
        source = folder / 'imports.s'
        source.write_text('.text\n.globl '+prefix+'mainCRTStartup\n'+prefix+'mainCRTStartup: ret\n.data\n'+''.join(('.long ' if arch=='x86' else '.quad ')+'__imp_'+prefix+'f'+str(i)+'\n' for i in range(128)))
        imports = folder / 'imports.obj'
        run(['llvm-mc','-triple='+triple,'-filetype=obj',source,'-o',imports],root,env)
        for mode in modes:
            for case in ('ordinary','gc','imports','dll'):
                flags = ['--no-fork','--threads=1']
                inputs = [imports,lib] if case=='imports' else [ordinary]
                if mode!='lld-link':
                    flags += ['-m',emulation,'-e',prefix+'mainCRTStartup']
                    if case=='gc': flags += ['--gc-sections']
                    if case=='dll': flags += ['--shared','--export-all-symbols']
                else:
                    flags += ['/entry:mainCRTStartup','/subsystem:console','/safeseh:no']
                    if case=='gc': flags += ['/opt:ref']
                    if case=='dll': flags += ['/dll','/noimplib']+['/export:f'+str(i) for i in range(256)]
                row={'arch':arch,'mode':mode,'case':case,'facts':{},'measurements':{}}
                samples={arm:[] for arm in binaries}
                for sample in range(a.samples):
                    for arm in (('baseline','candidate') if sample%2==0 else ('candidate','baseline')):
                        output=folder/(mode+'-'+case+'-'+arm+'.exe')
                        command=[drivers[arm][mode],*flags,*inputs]
                        command += ['/out:'+str(output)] if mode=='lld-link' else ['-o',output]
                        log=folder/(mode+'-'+case+'-'+arm+'-'+str(sample)+'.perf')
                        run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',log,'--',*command],root,env)
                        match=re.search(r'^([0-9]+);[^\n]*instructions:u',log.read_text(),re.M)
                        assert match,log.read_text()
                        samples[arm].append(int(match[1]))
                        row['facts'][arm]=facts(output,case)
                assert row['facts']['baseline']==row['facts']['candidate']
                for arm,values in samples.items():row['measurements'][arm]={'samples':values,'median':statistics.median(values)}
                row['percent_change']=(statistics.median(samples['candidate'])/statistics.median(samples['baseline'])-1)*100
                report['rows'].append(row)
                (root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
                print(arch,mode,case,f'{row["percent_change"]:+.4f}%',flush=True)
    print(root/'report.json')


if __name__=='__main__': main()
