#!/usr/bin/env python3
"""Run the F8--F23 regression matrix and retain routes, skips and tool identity."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    root = Path(__file__).resolve().parent.parent
    report = args.report.resolve()
    report.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    suites = [(name, 'test-' + name + '.py', []) for name in [
        'z8', 'z3-scripts', 'z4-resolution', 'z9', 'z2', 'elf-symbol-metadata',
        'elf-load-address-boundaries', 'elf-relro-packing', 'elf-conditional-providers',
        'elf-borrowed-tls', 'elf-common-alignment', 'elf-nobits-relro', 'z6-macho',
        'macho-backlog', 'correctness-f10-f22']]
    suites += [
        ('wasm-z7', 'test-wasm.py', ['-k', 'test_z7']),
        ('wasm-tls', 'test-wasm.py', ['-k', 'tls']),
        ('wasm-intersections', 'test-wasm.py', [
            'WasmTests.test_repeated_partial_table_abi',
            'WasmTests.test_lifecycle_archive_activation_and_lto',
            'WasmTests.test_cooperative_tls_template_zero_transitions'])]
    with tempfile.TemporaryDirectory(prefix='bald-f8-f23-validation-') as d:
        wasm = Path(d) / 'bald-wasm'
        shutil.copy2(binary, wasm)

        def run(suite):
            name, script, flags = suite
            command = [sys.executable, str(root/'scripts'/script),
                       str(wasm if script == 'test-wasm.py' else binary), '-v', *flags]
            settings = dict(env)
            if name in ['correctness-f10-f22', 'z9']:
                trace = report / ('pe-routes.json' if name == 'correctness-f10-f22' else 'elf-reuse.log')
                trace.unlink(missing_ok=True)
                settings['BALD_AUDIT_TRACE'] = str(trace)
            start = time.monotonic()
            result = subprocess.run(command, cwd=root, env=settings, capture_output=True,
                                    text=True, timeout=600)
            text = result.stdout + result.stderr
            (report/(name+'.log')).write_text(text)
            skipped = re.findall(r"(?m)^.*skipped [^\n]*", text)
            row = dict(suite=name, command=command, returncode=result.returncode,
                       seconds=time.monotonic()-start, skipped=skipped)
            print(name, 'PASS' if result.returncode == 0 else 'FAIL', flush=True)
            return row

        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(run, suites))
    identity = dict(binary=str(binary), binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        source_diff_sha256=hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary'], cwd=root)).hexdigest(),
        suites=results)
    identity['versions'] = {name: subprocess.check_output(command, env=env, text=True).splitlines()[0]
        for name, command in [('clang', ['clang', '--version']), ('gnu', ['ld', '--version']),
                              ('rustc', ['rustc', '--version']),
                              ('lld', [str(reference_lld('ld.lld')), '--version'])]}
    (report/'validation.json').write_text(json.dumps(identity, indent=2)+'\n')
    return int(any(result['returncode'] for result in results))


if __name__ == '__main__':
    sys.exit(main())
