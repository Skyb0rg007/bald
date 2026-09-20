#!/usr/bin/env python3
"""Add PE dispatch boundary cases to the host-policy benchmark corpus."""
import argparse
import json
from pathlib import Path

import importlib.util

spec = importlib.util.spec_from_file_location('host_policy', Path(__file__).with_name('bench-linux-pe-host-policy.py'))
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--controls', type=Path, required=True)
    args = parser.parse_args()
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    cases = json.loads((args.controls / 'cases.json').read_text())
    for arch, target in [('x64', 'x86_64-pc-windows-msvc'), ('arm64', 'aarch64-pc-windows-msvc')]:
        directory = work / arch
        directory.mkdir(exist_ok=True)
        for kib in [64, 512, 1000, 1040, 2048, 4096]:
            source = directory / f'bytes{kib}.c'
            source.write_text(f'volatile unsigned char data[{kib * 1024}] = {{1}};\n'
                              '__declspec(dllexport) int tiny(int x) { return data[x&1023]; }\n')
            obj = source.with_suffix('.obj')
            host.run(['/usr/lib/llvm-18/bin/clang', '-target', target, '-O1', '-c', source, '-o', obj])
            archive = source.with_suffix('.lib')
            archive.unlink(missing_ok=True)
            host.run(['/usr/lib/llvm-18/bin/llvm-ar', 'rcs', archive, obj])
            for kind, path in [('direct', obj), ('archive', archive)]:
                cases.append(dict(name=f'{arch}-{kib}k-{kind}', arch=arch, inputs=[str(path)],
                                  roots=['tiny'], debug=False, expected_exports=1,
                                  minimum_image_bytes=kib * 1024, input_bytes=path.stat().st_size))
        for count in [1000, 4000]:
            source = directory / f'dense{count}.c'
            source.write_text('\n'.join(
                f'__declspec(dllexport) int f{i}_0(int x) {{ return x * {i + 1} + {i}; }}'
                for i in range(count)))
            obj = source.with_suffix('.obj')
            host.run(['/usr/lib/llvm-18/bin/clang', '-target', target, '-O1', '-c', source, '-o', obj])
            cases.append(dict(name=f'{arch}-dense{count}', arch=arch, inputs=[str(obj)],
                              debug=False, expected_exports=count, minimum_image_bytes=1,
                              input_bytes=obj.stat().st_size))
        objects = []
        for index in range(48):
            source = directory / f'fan{index}.c'
            source.write_text(f'__declspec(dllexport) int f{index}_0(int x) {{ return x+{index}; }}\n')
            obj = source.with_suffix('.obj')
            host.run(['/usr/lib/llvm-18/bin/clang', '-target', target, '-O1', '-c', source, '-o', obj])
            objects.append(obj)
        for count in [16, 47, 48]:
            cases.append(dict(name=f'{arch}-fan{count}', arch=arch, inputs=list(map(str, objects[:count])),
                              debug=False, expected_exports=count, minimum_image_bytes=1,
                              input_bytes=sum(p.stat().st_size for p in objects[:count])))
    for case in cases:
        case['input_sha256'] = {p: host.sha(Path(p)) for p in case['inputs']}
    (work / 'cases.json').write_text(json.dumps(cases, indent=2) + '\n')


if __name__ == '__main__':
    main()
