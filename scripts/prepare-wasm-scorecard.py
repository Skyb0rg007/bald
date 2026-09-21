#!/usr/bin/env python3
"""Prepare the complete 49-workload WebAssembly scorecard from a host config.

Tool/capture locations are configurable; workload coverage is fixed. Missing
Rust, LTO backends or application captures fail preparation rather than reduce
the suite. Compilation and SDK post-link checks never enter measurement.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import wasm_benchmark_suite as suite

ROOT = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_config(config):
    required = {'tools', 'arms', 'normal_manifest', 'large_manifest', 'capture_arms', 'application_report', 'sdk'}
    if set(config) != required:
        raise ValueError('host config must contain exactly: '+', '.join(sorted(required)))
    if set(config['tools']) != {'clang', 'cxx', 'ar', 'lld', 'node', 'rustc'}:
        raise ValueError('tools must specify clang, cxx, ar, lld, node and rustc')
    if not {'bald', 'lld', 'wild', 'reld'} <= set(config['arms']):
        raise ValueError('standard scorecard requires bald, lld, wild and reld arms')
    if set(config['capture_arms']) != set(config['arms']):
        raise ValueError('capture_arms must map every configured arm to a source arm (or -)')


def select_capture_cases(manifest, required):
    """Accept old captures, omitting only explicitly superseded standard rows."""
    suite.require_cases(manifest['cases'], required)
    superseded = suite.SUPERSEDED_CAPTURED if required == suite.CAPTURED else {}
    cases = [case for case in manifest['cases'] if case['name'] not in superseded]
    suite.require_cases(cases, required, exact=True)
    return {**manifest, 'cases': cases}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', type=Path, required=True, help='host-specific tool and existing capture locations')
    p.add_argument('--directory', type=Path, required=True)
    a = p.parse_args()
    config = json.loads(a.config.read_text())
    try:
        validate_config(config)
        for key, required in [('normal_manifest', suite.CAPTURED), ('large_manifest', suite.LARGE)]:
            select_capture_cases(json.loads(Path(config[key]).read_text()), required)
        source = json.loads(Path(config['application_report']).read_text())
        suite.require_cases([{'name': 'app-'+c['case']} for c in source['cases']], suite.APPLICATIONS)
    except (ValueError, KeyError, OSError) as error:
        p.error(str(error))
    directory = a.directory.resolve()
    directory.mkdir(parents=True)
    arms = directory/'arms.json'
    arms.write_text(json.dumps(config['arms'], indent=2)+'\n')
    commands = []

    def run(script, *args):
        command = [sys.executable, str(ROOT/script), *map(str, args)]
        commands.append(command)
        with (directory/'preparation.log').open('a') as log:
            log.write(json.dumps(command)+'\n')
            log.flush()
            result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f'preparation failed; see {directory / "preparation.log"}')

    tool_args = [part for name, value in config['tools'].items() for part in ('--'+name, value)]
    run('prepare-wasm-benchmarks.py', '--directory', directory/'core', '--arms', arms, '--lto', *tool_args)
    manifests = [directory/'core/manifest.json']
    mappings = [part for target, source in config['capture_arms'].items() for part in ('--map', target+'='+source)]
    for kind in ('normal', 'large'):
        path = directory/(kind+'.json')
        run('import-wasm-benchmarks.py', '--source', config[kind+'_manifest'], '--arms', arms,
            '--output', path, *mappings)
        # Import first so the original capture and all its input hashes are
        # verified and retained. Do not rewrite the external source manifest.
        required = suite.CAPTURED if kind == 'normal' else suite.LARGE
        imported = select_capture_cases(json.loads(path.read_text()), required)
        path.write_text(json.dumps(imported, indent=2)+'\n')
        manifests.append(path)
    path = directory/'applications.json'
    run('prepare-wasm-application-benchmarks.py', '--capture-report', config['application_report'],
        '--arms', arms, '--sdk', config['sdk'], '--node', config['tools']['node'], '--output', path)
    manifests.append(path)
    manifest = load('bench-wasm-scorecard').merge_manifests(manifests)
    suite.require_cases(manifest['cases'], exact=True)
    manifest['benchmark_suite'] = 'standard-wasm'
    for path in (a.config.resolve(), Path(__file__).resolve(), ROOT/'wasm_benchmark_suite.py'):
        manifest['input_sha256'][str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    (directory/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    (directory/'preparation.json').write_text(json.dumps({'config': config, 'commands': commands}, indent=2)+'\n')
    print(f'Complete standard scorecard prepared: {len(manifest["cases"])} workloads; {directory / "manifest.json"}')


if __name__ == '__main__':
    main()
