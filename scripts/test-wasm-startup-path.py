#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential Emscripten startup dependency search and locateFile acceptance."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdk', type=Path, required=True)
    p.add_argument('--linker', type=Path, required=True)
    p.add_argument('--report', type=Path, required=True)
    a = p.parse_args()
    sdk, linker = a.sdk.resolve(), a.linker.resolve()
    emcc = sdk/'upstream/emscripten/emcc'
    node = next((sdk/'node').glob('*/bin/node'))
    env = {**os.environ, 'RAYON_NUM_THREADS': '2', 'EMCC_CORES': '2', 'BINARYEN_CORES': '2', 'EMCC_SKIP_SANITY_CHECK': '1'}
    records = []
    with tempfile.TemporaryDirectory(prefix='bald-startup-path-') as temporary:
        root = Path(temporary); tools = root/'tools'; tools.mkdir()
        for tool in (sdk/'upstream/bin').iterdir():
            (tools/tool.name).symlink_to(linker if tool.name == 'wasm-ld' else tool)
        def compile(producer, args):
            subprocess.run([str(emcc), *map(str, args)], check=True,
                           env={**env, 'EM_LLVM_ROOT': str(tools if producer == 'bald' else sdk/'upstream/bin')})
        for width in (32, 64):
            flags = ['-sMEMORY64=1'] if width == 64 else []
            for producer in ('bald', 'lld'):
                d = root/f'{width}-{producer}'; d.mkdir()
                plugins = d/'plugins'; plugins.mkdir()
                leaf = plugins/'libleaf.so'
                source = d/'leaf.c'
                source.write_text('static int value=20; __attribute__((constructor)) static void init(void){value++;} int leaf(void){return value*2;}')
                compile(producer, [source, '-sSIDE_MODULE=1', '-O1', *flags, '-o', leaf])
                parent = d/'parent.wasm'; source = d/'parent.c'
                source.write_text('extern int leaf(void); int result(void){return leaf();}')
                compile(producer, [source, leaf, '-sSIDE_MODULE=1', '-O1', '-Wl,--rpath=$ORIGIN/plugins', *flags, '-o', parent])
                main_c = d/'main.c'
                main_c.write_text('#include <stdio.h>\nextern int result(void); int main(void){int n=result();printf("answer=%d\\n",n);return n!=42;}')
                pre = d/'locate.js'
                pre.write_text("Module['locateFile']=(path,prefix)=>prefix+(path==='libleaf.so'?'plugins/':'')+path;\n")
                for host in ('bald', 'lld'):
                    for locate in (False, True):
                        output = d/f'{host}-{locate}.js'
                        compile(host, [main_c, parent, '-L'+str(plugins), '-sMAIN_MODULE=2', '-sENVIRONMENT=node',
                                       *flags, *(['--pre-js', pre] if locate else []), '-o', output])
                        result = subprocess.run([str(node), str(output)], env=env, text=True, capture_output=True, timeout=60)
                        if locate:
                            assert result.returncode == 0 and result.stdout.strip() == 'answer=42', (result.stdout, result.stderr)
                        else:
                            assert result.returncode != 0 and 'libleaf.so' in result.stderr, (result.stdout, result.stderr)
                        records.append({'width': width, 'library_linker': producer, 'host_linker': host,
                                        'locate_file': locate, 'result': 'answer=42' if locate else 'startup does not search rpath'})
                    print(f'PASS: startup path wasm{width}, libraries={producer}, host={host}', flush=True)
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(records, indent=2)+'\n')


if __name__ == '__main__':
    main()
