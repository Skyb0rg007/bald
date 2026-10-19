#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Measure retired user instructions for matching bald/LLD WebAssembly links.

Build bald-wasm with --release first. Generates a deterministic live call chain
and dead functions, checks runtime results, then alternates perf samples.
No wall-clock performance claim is made. Requires Linux perf, clang and Node.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import tempfile

from reference_lld import reference_lld


def run(args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', default='target/release/bald-wasm')
    parser.add_argument('--lld', default=None,
                        help='reference wasm-ld (default: the pinned toolchain\'s, scripts/reference_lld.py)')
    parser.add_argument('--lto', choices=['full','thin'], help='compile bitcode and measure LTO, including worker descendants')
    parser.add_argument('--lto-adapter', type=Path, help='force the bald LLVM resolution worker for LTO')
    parser.add_argument('--objects', type=int, nargs='+', default=[16, 128, 512])
    parser.add_argument('--dependency', action='store_true', help='link against a shared-library dependency')
    parser.add_argument('--shared-library', action='store_true')
    parser.add_argument('--symbolic', action='store_true')
    parser.add_argument('--pie', action='store_true')
    parser.add_argument('--rpath', action='append', default=[])
    parser.add_argument('--relocatable', action='store_true')
    parser.add_argument('--memory64', action='store_true')
    parser.add_argument('--shared-memory', action='store_true')
    parser.add_argument('--tls', action='store_true', help='use thread-local data in shared-memory fixtures')
    parser.add_argument('--compress-relocations', action='store_true')
    parser.add_argument('--samples', type=int, default=5)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.lld = args.lld or reference_lld('wasm-ld')
    if args.lto_adapter and not args.lto:
        parser.error('--lto-adapter requires --lto')
    if args.samples < 1 or any(n < 1 for n in args.objects):
        parser.error('object and sample counts must be positive')
    if args.symbolic and not args.shared_library:
        parser.error('--symbolic requires --shared-library')
    pic = args.shared_library or args.pie
    if args.pie and args.shared_library:
        parser.error('--pie and --shared-library are mutually exclusive')
    if args.dependency and not pic:
        parser.error('--dependency requires --shared-library or --pie')
    if pic and args.relocatable:
        parser.error('shared libraries cannot combine with partial output')
    if args.tls and not args.shared_memory:
        parser.error('--tls requires --shared-memory')
    if args.relocatable and (args.shared_memory or args.compress_relocations):
        parser.error('partial links do not use final shared-memory/compression modes')
    base_flags = ['-r', '--strip-debug'] if args.relocatable else ['--no-entry', '--export=f0', '--gc-sections', '--strip-all']
    if pic:
        base_flags = [*(['--pie','--no-entry','--import-memory'] if args.pie else ['--shared']), '--export=f0', '--export=__wasm_call_ctors', '--strip-all']
    if args.symbolic:
        base_flags.extend(['-Bsymbolic', '--no-export-dynamic'])
    bald = Path(args.bald).resolve()
    bald_flags = ['--lto-adapter='+str(args.lto_adapter.resolve())] if args.lto_adapter else []
    flags = ['--compress-relocations'] if args.compress_relocations else []
    flags.extend('--rpath='+path for path in args.rpath)
    if args.shared_memory:
        flags.append('--shared-memory')
    if args.memory64:
        flags.append('-mwasm64')
        if args.shared_memory:
            flags.append('--max-memory=16777216')
    if args.lto:
        flags.extend(['--lto-O2','--lto-CGO2','--thinlto-jobs=2','--lto-partitions=1'])
    node_flags = ['--experimental-wasm-memory64'] if args.memory64 and '--experimental-wasm-memory64' in run(['node','--v8-options']).stdout else []
    compile_flags = ['-matomics', '-mbulk-memory'] if args.shared_memory else []
    if args.lto:
        compile_flags.append('-flto='+args.lto)
    if pic:
        compile_flags.extend(['-fPIC', '-fvisibility=default' if args.symbolic else '-fvisibility=hidden'])
    report = {
        'metric': 'retired user-mode instructions (perf instructions:u)',
        'scope': 'process and descendants; bald includes output validation; fresh output; warm input cache; no persistent ThinLTO cache',
        'lto': args.lto,
        'bald_extra_flags': bald_flags,
        'lto_adapter_sha256': hashlib.sha256(args.lto_adapter.read_bytes()).hexdigest() if args.lto_adapter else None,
        'lto_adapter_version': run([args.lto_adapter,'--version']).stdout.strip() if args.lto_adapter else None,
        'build': 'bald-wasm standalone release profile (ThinLTO); comparison LLD identified below',
        'memory64': args.memory64,
        'relocatable': args.relocatable,
        'shared_library': args.shared_library,
        'symbolic': args.symbolic,
        'pie': args.pie,
        'dependency': args.dependency,
        'link_flags': [*base_flags, *flags],
        'shared_memory': args.shared_memory,
        'tls': args.tls,
        'compress_relocations': args.compress_relocations,
        'kernel': platform.release(),
        'cpu': next((line.split(':',1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), 'unknown'),
        'clang': run(['clang','--version']).stdout.splitlines()[0],
        'lld': run([args.lld,'--version']).stdout.strip(),
        'bald_sha256': hashlib.sha256(bald.read_bytes()).hexdigest(),
        'runs': [],
    }
    with tempfile.TemporaryDirectory(prefix='bald-wasm-perf-') as tmp:
        root = Path(tmp)
        for n in args.objects:
            work = root / str(n)
            work.mkdir()
            objects = []
            for i in range(n):
                source = work / f'f{i}.c'
                source.write_text(
                    (f'extern int f{i+1}(int); int f{i}(int x) {{ return f{i+1}(x)+1; }}' if i+1 < n else f'int f{i}(int x) {{ return x+1; }}')
                    + f' int unused{i}(int x) {{ return x*{i+2}; }}\n')
                if args.shared_memory or pic:
                    source.write_text(f'volatile int value{i} = 1;\n' + source.read_text().replace('return x+1;', f'return x+value{i};').replace('(x)+1;', f'(x)+value{i};'))
                if args.tls:
                    source.write_text('_Thread_local ' + source.read_text())
                if args.dependency and i == n-1:
                    source.write_text('extern int external_value(void);\n'+source.read_text().replace(f'x+value{i}', 'x+external_value()'))
                if args.memory64:
                    source.write_text(re.sub(r'\bint\b', 'long', source.read_text()))
                obj = source.with_suffix('.o')
                run(['clang','--target='+('wasm64' if args.memory64 else 'wasm32')+'-unknown-unknown','-O2','-ffunction-sections',*compile_flags,'-c',source,'-o',obj])
                objects.append(obj)
            dependency = work / 'libexternal.so'
            if args.dependency:
                provider = work / 'provider.c'
                provider.write_text(('long' if args.memory64 else 'int')+' external_value(void){return 1;}')
                run(['clang','--target='+('wasm64' if args.memory64 else 'wasm32')+'-unknown-unknown','-fPIC','-fvisibility=default','-O2','-c',provider,'-o',provider.with_suffix('.o')])
                run([args.lld,'--shared',*(['-mwasm64'] if args.memory64 else []),provider.with_suffix('.o'),'-o',dependency])
                objects.append(dependency)
            response = work / 'inputs.rsp'
            response.write_text('\n'.join(f'"{o}"' for o in objects))
            results = {name: {'instructions': [], 'counter_running_percent': [], 'output_bytes': 0} for name in ['bald', 'lld']}
            for name, tool in [('bald',bald), ('lld',args.lld)]:
                out = work / f'{name}.wasm'
                cmd = [tool, *base_flags, *flags, *(bald_flags if name=='bald' else []), '@'+str(response), '-o', out]
                run(cmd)
                executable = out
                if args.relocatable:
                    executable = work / f'{name}.linked.wasm'
                    run([args.lld, '--no-entry', '--export=f0', '--gc-sections', '--strip-all', *flags, out, '-o', executable])
                js = "const fs=require('fs'); const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1]))).exports; if(Number(e.f0(process.argv[3]==='64'?0n:0))!==Number(process.argv[2])) process.exit(1);"
                if pic:
                    js = """const fs=require('fs'); const wide=process.argv[3]==='64',ptr=n=>wide?BigInt(n):n;
                    const memory=new WebAssembly.Memory({initial:16,...(wide?{address:'i64'}:{})});
                    const table=new WebAssembly.Table({initial:2048,element:'anyfunc'});
                    const env={
                    memory,__indirect_function_table:table,__memory_base:ptr(4096),__table_base:ptr(1),__table_base32:1,
                    __stack_pointer:new WebAssembly.Global({value:wide?'i64':'i32',mutable:true},ptr(65536))};
                    if(process.argv[4]) { const d=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[4])),{env}).exports;
                    d.__wasm_apply_data_relocs?.();d.__wasm_call_ctors?.();env.external_value=d.external_value; }
                    const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])),{env}).exports;
                    e.__wasm_apply_data_relocs?.();e.__wasm_call_ctors?.();
                    if(Number(e.f0(ptr(0)))!==Number(process.argv[2]))process.exit(1);"""
                    if args.shared_memory:
                        js=js.replace('initial:16,...', 'initial:16,maximum:256,shared:true,...')
                run(['node',*node_flags,'-e',js,executable,n,'64' if args.memory64 else '32',*([dependency] if args.dependency else [])])
                results[name]['output_bytes'] = out.stat().st_size
            for sample in range(args.samples):
                order = [('bald',bald),('lld',args.lld)]
                if sample % 2:
                    order.reverse()
                for name, tool in order:
                    out = work / f'{name}.wasm'
                    out.unlink(missing_ok=True)
                    counters = work / f'{name}.perf.csv'
                    cmd = [tool,*base_flags,*flags,*(bald_flags if name=='bald' else []),'@'+str(response),'-o',out]
                    run(['perf','stat','--no-big-num','-x',',','-o',counters,'-e','instructions:u','--',*cmd])
                    rows = list(csv.reader(counters.read_text().splitlines()))
                    event = next(r for r in rows if len(r)>4 and r[2]=='instructions:u')
                    results[name]['instructions'].append(int(event[0]))
                    results[name]['counter_running_percent'].append(float(event[4]))
            for result in results.values():
                result['median_instructions'] = statistics.median(result['instructions'])
            record = {'objects': n, 'results': results, 'bald_over_lld': results['bald']['median_instructions']/results['lld']['median_instructions']}
            report['runs'].append(record)
            print(json.dumps(record), flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
