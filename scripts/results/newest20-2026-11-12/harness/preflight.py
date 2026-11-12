"""Fail closed on canonical test prerequisites, including silent tool guards."""
import ctypes, hashlib, os, pathlib, re, shutil, subprocess, tempfile

REQUIRED = {
    'audit42_script': ['clang', 'llvm-nm', 'gcc', 'aarch64-linux-gnu-gcc', 'qemu-aarch64-static'],
    'audit34_pegnu': ['clang', 'llvm-readobj', 'x86_64-w64-mingw32-as', 'x86_64-w64-mingw32-dlltool', 'i686-w64-mingw32-as', 'i686-w64-mingw32-dlltool'],
    'audit45_coffharness': ['clang', 'llvm-dlltool', 'llvm-pdbutil'],
    'audit45_wasmharness': ['clang', 'node'],
    'audit46_scriptharness': ['gcc', 'aarch64-linux-gnu-gcc', 'riscv64-linux-gnu-gcc', 'qemu-aarch64-static', 'qemu-riscv64-static', 'readelf', 'strip'],
    'audit46_relocharness': ['aarch64-linux-gnu-gcc', 'powerpc64le-linux-gnu-gcc', 'qemu-aarch64-static', 'qemu-ppc64le-static'],
    'audit46_relocatableharness': ['gcc', 'clang'],
    'audit46_gnupeharness': ['x86_64-w64-mingw32-gcc', 'x86_64-w64-mingw32-ar', 'llvm-readobj'],
    'audit47_gnupeharness': ['x86_64-w64-mingw32-gcc', 'x86_64-w64-mingw32-ar', 'llvm-readobj', 'wine'],
    'audit47_gnupedelay': ['x86_64-w64-mingw32-gcc', 'x86_64-w64-mingw32-dlltool', 'wine'],
}

def check(suites, manifest):
    evidence = {'status': 'passed', 'tools': [], 'errors': [], 'silent_guards_checked': True}
    def command(tool, flags=('--version',)):
        try:
            output = subprocess.run([tool, *flags], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            version = output.stdout.decode(errors='replace')
            # LLVM18's dlltool prints its recognized help with exit1.
            recognized_dlltool_help = tool == 'llvm-dlltool' and output.returncode == 1 and 'OVERVIEW: llvm-dlltool' in version
            if output.returncode and not recognized_dlltool_help:
                raise RuntimeError(f'{tool} {flags}: exit {output.returncode}: {version[:300]}')
            return version
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as error:
            evidence['errors'].append(str(error))
            return ''
    for name in sorted({tool for suite in suites for tool in REQUIRED[suite]}):
        version = command(name, ('--help',) if name == 'llvm-dlltool' else ('--version',))
        evidence['tools'].append({'tool': name, 'path': shutil.which(name), 'version': version.strip().splitlines()[:2]})
    # Audit34 tools() silently returns false if clang cannot emit COFF.
    if 'audit34_pegnu' in suites and shutil.which('clang'):
        with tempfile.TemporaryDirectory(prefix='newest20-coff-probe-') as scratch:
            output = subprocess.run(['clang', '--target=x86_64-pc-windows-msvc', '-c', '-x', 'c', '-', '-o', str(pathlib.Path(scratch)/'probe.obj')], input=b'', stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            evidence['clang_coff_probe'] = {'exit_code': output.returncode, 'diagnostics': output.stdout.decode(errors='replace')}
            if output.returncode:
                evidence['errors'].append('clang COFF probe failed; Audit34 tools() would silently skip')
    # Reference paths can silently omit comparison branches; require them all.
    references = {row['new'] for suite in manifest['suites'] if suite['suite'] in suites for row in suite['path_adapters'] if '/binutils-2.44' in row['old'] or row['old'].endswith('-ld.bfd')}
    evidence['gnu_references'] = []
    for path in sorted(references):
        version = command(path)
        evidence['gnu_references'].append({'path': path, 'version': version.strip()})
        if 'GNU ld' not in version or '2.44' not in version:
            evidence['errors'].append(f'{path} must be a genuine GNU ld 2.44 reference')
    rustc = os.environ.get('RUSTC', 'rustc')
    sysroot = command(rustc, ('--print', 'sysroot')).strip()
    host = re.search(r'^host: (.+)$', command(rustc, ('-vV',)), re.M)
    lld = pathlib.Path(os.environ['BALD_REFERENCE_LLD']) if os.environ.get('BALD_REFERENCE_LLD') else pathlib.Path(sysroot)/'lib/rustlib'/host[1]/'bin/rust-lld' if host else None
    if lld is None:
        evidence['errors'].append('cannot locate genuine reference rust-lld')
    else:
        if not lld.is_absolute():
            lld = pathlib.Path('/workspace/bald')/lld
        version = command(str(lld), ('-flavor', 'wasm', '--version'))
        evidence['lld_reference'] = {'path': str(lld), 'version': version.strip()}
        match = re.search(r'LLD (\d+)', version)
        if not match or int(match[1]) < 23:
            evidence['errors'].append('reference LLD must be genuine LLD 23 or newer')
        elif lld.is_file():
            evidence['lld_reference']['sha256'] = hashlib.sha256(lld.read_bytes()).hexdigest()
    # Actual canonical Wasm/COFF tests have no LTO early-return guard. Require
    # a loadable matching runtime as well as the exercised bitcode assertions.
    if set(suites) & {'audit45_wasmharness', 'audit45_coffharness'}:
        config = os.environ.get('LLVM_CONFIG', 'llvm-config')
        libdir = command(config, ('--libdir',)).strip()
        libraries = list(pathlib.Path(libdir).glob('libLTO.so*')) if libdir else []
        try:
            runtime = next(path for path in libraries if path.is_file()).resolve()
            ctypes.CDLL(str(runtime))
            evidence['llvm_runtime'] = {'path': str(runtime), 'loadable': True}
        except (StopIteration, OSError) as error:
            evidence['errors'].append(f'loadable LLVM LTO runtime required: {error}')
    if evidence['errors']:
        evidence['status'] = 'blocked'
    return evidence
