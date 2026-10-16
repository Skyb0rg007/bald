"""Pinned, unmodified WASI applications and retained final-link inputs."""
from pathlib import Path
import sys

from script_support import load_script
from wasm_capture import ROOT

RIPGREP_COMMIT = '4649aa9700619f94cf9c66876e9549d83420e16c'
RIPGREP_SHA256 = '0e815611527b663310e024ea73e0672c8f6a4fa277207037affad1d8905f515c'


def add_application(builder, name, folder, application, *, flags=(), language='C', shape=None):
    checks = [{'command': [sys.executable, str(ROOT/'fixtures/wasm-bench/check-wasi-app.py'),
                           builder.tools['node'], '{output}', application],
               'stdout': application+'=ok\n'}]
    builder.add(name, flags=[*flags, *builder.captured_arguments(folder)], checks=checks,
                family='application', language=language, shape=shape, captured=True)
    builder.cases[-1]['metadata']['population'] = 'captured-unclassified'


def rust_applications(builder, cargo):
    pulldown = load_script('test-wasm-rust-application.py')
    builder.track(pulldown.__file__)
    sources = [('pulldown-cmark', pulldown.URL, pulldown.SHA256, 'pulldown-cmark'),
               ('ripgrep', f'https://codeload.github.com/BurntSushi/ripgrep/tar.gz/{RIPGREP_COMMIT}',
                RIPGREP_SHA256, 'rg')]
    for application, url, digest, binary in sources:
        source = builder.source(application, url, digest)
        builder.track(source/'Cargo.lock')
        folder = builder.directory/(application+'-capture')
        wrapper, environment = builder.capture_environment(folder, builder.tools['lld'])
        environment.update(CARGO_TARGET_DIR=str(builder.directory/(application+'-target')),
                           RUSTC=builder.tools['rustc'],
                           CARGO_ENCODED_RUSTFLAGS='\x1f'.join(['-C', 'linker='+str(wrapper), '-C', 'strip=debuginfo']))
        builder.run([cargo, 'build', '--locked', *(['--offline'] if builder.offline else []),
                     '--manifest-path', source/'Cargo.toml', '--release', '--target', 'wasm32-wasip1',
                     '--bin', binary], env=environment)
        add_application(builder, 'rust-'+application, folder, application, language='Rust',
                        flags=['--strip-debug'], shape={'source_sha256': digest,
                                                       'source_url': url, 'cargo_lock_sha256': builder.inputs[str(source/'Cargo.lock')]})


def zlib(builder, sdk):
    applications = load_script('test-wasm-applications.py')
    builder.track(applications.__file__)
    version, url, digest = applications.SOURCES['zlib']
    source = builder.source('zlib', url, digest)
    compiler, linker = sdk/'bin/clang', sdk/'bin/wasm-ld'
    builder.track(compiler)
    builder.track(linker)
    # Driver-selected startup objects, libraries, and headers are part of the
    # preparation identity even when the final argv names them via -L/-l.
    for path in sorted((sdk/'share/wasi-sysroot').rglob('*')):
        if path.is_file():
            builder.track(path)
    objects = []
    fixture = ROOT/'fixtures/wasm-compat/zlib.c'
    builder.track(fixture)
    for index, path in enumerate([*sorted(path for path in source.glob('*.c')
                                          if path.name not in ('example.c', 'minigzip.c')), fixture]):
        obj = builder.directory/f'zlib-{index}.o'
        builder.run([compiler, '-O2', '-DZ_HAVE_UNISTD_H', '-I'+str(source), '-c', path, '-o', obj])
        builder.track(obj)
        objects.append(str(obj))
    archive = builder.archive('zlib', objects[:-1])
    folder = builder.directory/'zlib-capture'
    wrapper, environment = builder.capture_environment(folder, linker)
    builder.run([compiler, '-O2', '-Wl,--strip-debug', '-Wl,-z,stack-size=1048576',
                 '-fuse-ld='+str(wrapper), objects[-1], archive, '-o', folder/'reference.wasm'], env=environment)
    add_application(builder, 'wasi-zlib', folder, 'zlib', shape={'source_version': version,
                                                              'source_sha256': digest, 'source_url': url})
