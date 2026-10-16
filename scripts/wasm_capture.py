"""Preparation primitives for the versioned, regenerated Wasm capture corpus."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.request

import bench_env
from script_support import sha256_file

ROOT = Path(__file__).resolve().parent
GENERATION = 'regenerated-wasm-v1'


class Builder:
    def __init__(self, directory, tools, arms, offline=False):
        self.directory, self.tools, self.arms = directory, tools, arms
        self.offline = offline
        self.environment = bench_env.controlled_environment()
        for name in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS'):
            self.environment.pop(name, None)
        self.environment.update(CARGO_BUILD_JOBS='2', RAYON_NUM_THREADS='2')
        self.inputs, self.commands, self.cases = {}, [], []
        for path in [Path(__file__), ROOT/'bench_env.py', ROOT/'script_support.py',
                     ROOT/'fixtures/wasm-bench/capture-link.py',
                     ROOT/'fixtures/wasm-bench/check-wasi-app.py',
                     ROOT/'fixtures/wasm-bench/wasi.cjs',
                     ROOT/'fixtures/wasm-bench/check.cjs',
                     ROOT/'fixtures/wasm-bench/check-shape.cjs',
                     ROOT/'fixtures/wasm-bench/check-partial.py', *map(Path, tools.values())]:
            self.track(path)

    def track(self, path):
        path = Path(path).absolute()
        self.inputs[str(path)] = sha256_file(path)

    def run(self, command, *, env=None):
        command = list(map(str, command))
        self.commands.append(command)
        result = subprocess.run(command, env=env or self.environment, capture_output=True, text=True)
        with (self.directory/'build.log').open('a') as log:
            log.write(json.dumps(command)+'\n'+result.stdout+result.stderr)
        if result.returncode:
            raise RuntimeError(f'preparation failed; see {self.directory / "build.log"}: {result.stderr[-2500:]}')
        return result

    def compile(self, name, source, *, flags=(), cpp=False):
        path = self.directory/(name+('.cc' if cpp else '.c'))
        path.write_text(source+'\n')
        output = path.with_suffix('.o')
        self.run([self.tools['cxx' if cpp else 'clang'], '--target=wasm32', '-O1',
                  '-ffunction-sections', '-fdata-sections', *flags, '-c', path, '-o', output])
        self.track(path)
        self.track(output)
        return str(output)

    def archive(self, name, objects):
        path = self.directory/(name+'.a')
        self.run([self.tools['ar'], 'rcsD', path, *objects])
        self.track(path)
        return str(path)

    def add(self, name, objects=(), expected=42, *, flags=(), family='code', language='C',
            partial=False, checks=None, shape=None, captured=False):
        arguments = ([] if captured else ['-r', '--strip-debug'] if partial else
                     ['--no-entry', '--export=result', '--gc-sections', '--stack-first', '--strip-debug'])
        arguments += [*flags, *objects]
        if checks is None:
            command = [self.tools['node'], str(ROOT/'fixtures/wasm-bench/check.cjs'), '{output}', str(expected)]
            if partial:
                command = [sys.executable, str(ROOT/'fixtures/wasm-bench/check-partial.py'),
                           self.tools['lld'], *command]
            checks = [{'command': command, 'stdout': str(expected)+'\n'}]
        self.cases.append({'name': name, 'arguments': {
            arm: [*[arg for arg in arguments if arg not in config.get('omit_arguments', [])],
                  '--threads={threads}'] for arm, config in self.arms.items()}, 'checks': checks,
            'debug_policy': 'forbid', 'metadata': {'family': family, 'language': language,
            'width': 32, 'mode': 'relocatable' if partial else 'native',
            'population': 'generated-unclassified', 'corpus_generation': GENERATION, **(shape or {})}})
        print('prepared', name, flush=True)

    def shape_check(self, property_, expected):
        self.cases[-1]['checks'].append({'command': [self.tools['node'],
            str(ROOT/'fixtures/wasm-bench/check-shape.cjs'), '{output}', property_, str(expected)],
            'stdout': property_+'=ok\n'})

    def source(self, name, url, digest):
        download = self.directory/(name+'.tar.gz')
        if not download.exists():
            if self.offline:
                raise ValueError(f'offline source archive missing: {download}')
            urllib.request.urlretrieve(url, download)
        if sha256_file(download) != digest:
            raise ValueError(f'source checksum mismatch: {download}')
        self.track(download)
        destination = self.directory/(name+'-source')
        with tarfile.open(download) as archive:
            archive.extractall(destination, filter='data')
        roots = list(destination.iterdir())
        if len(roots) != 1 or not roots[0].is_dir():
            raise ValueError(f'expected one source root in {download}')
        return roots[0]

    def capture_environment(self, folder, linker):
        folder.mkdir()
        # A private executable proxy avoids modifying the repository helper's mode.
        wrapper = folder/'capture-link.py'
        wrapper.write_text('#!'+sys.executable+'\n'+(ROOT/'fixtures/wasm-bench/capture-link.py').read_text())
        wrapper.chmod(0o755)
        self.track(wrapper)
        return wrapper, {**self.environment, 'WASM_CAPTURE_DIRECTORY': str(folder),
                         'WASM_CAPTURE_LINKER': str(linker)}

    def captured_arguments(self, folder):
        arguments = json.loads((folder/'arguments.json').read_text())
        index = arguments.index('-o')
        del arguments[index:index+2]
        if '-flavor' in arguments:
            index = arguments.index('-flavor')
            if arguments[index+1] != 'wasm':
                raise ValueError('capture is not WebAssembly')
            del arguments[index:index+2]
        for path in folder.iterdir():
            if path.is_file():
                self.track(path)
        return arguments

    def save(self, path, names):
        manifest = {'schema': 'bald.wasm-benchmark-corpus', 'arms': self.arms,
                    'environment': {'LC_ALL': 'C'}, 'input_sha256': self.inputs,
                    'scope': GENERATION+': rebuilt fixtures and pinned application final links; '
                    'new inputs, not recovered historical bytes; preparation excluded from measurement.',
                    'cases': [case for case in self.cases if case['name'] in names]}
        path.write_text(json.dumps(manifest, indent=2)+'\n')
