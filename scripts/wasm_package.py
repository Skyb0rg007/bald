"""Host runtime inspection shared by Wasm packaging and acceptance tests."""
import os
from pathlib import Path
import re
import subprocess
import sys


def run(*args):
    return subprocess.check_output(list(map(str, args)), text=True).strip()


def llvm_dependency(name):
    return Path(name).name.lower().startswith(('libllvm', 'liblto', 'llvm.', 'llvm-', 'lto.'))


def macho_dependencies(text):
    return [line.strip().split(' (compatibility version', 1)[0]
            for line in text.splitlines()[1:] if ' (compatibility version' in line]


def pe_dependencies(text):
    return re.findall(r'^\s*Name: (.+\.dll)\s*$', text, re.MULTILINE | re.IGNORECASE)


def dependencies(path, search=(), readobj='llvm-readobj'):
    """Inspect trusted build products only. Keys preserve original loader names."""
    path = Path(path)
    if sys.platform == 'linux':
        result = run('ldd', path)
        if 'not found' in result:
            raise RuntimeError(f'Unresolved runtime dependency in {path}:\n{result}')
        return {m[1]: Path(m[2]) for m in
                re.finditer(r'^\s*(\S+) => (/.+?) \(', result, re.MULTILINE)}
    if sys.platform == 'darwin':
        names = macho_dependencies(run('otool', '-L', path))
        ids = run('otool', '-D', path).splitlines()[1:]
        commands = run('otool', '-l', path)
        rpaths = re.findall(r'cmd LC_RPATH\s+cmdsize \d+\s+path (.+?) \(offset', commands)
        locations = [path.parent, *map(Path, search)]
        locations.extend(Path(r.replace('@loader_path', str(path.parent))) for r in rpaths)
        result = {}
        for name in names:
            if name in ids: continue  # A dylib's own install ID is not a dependency.
            if name.startswith(('/usr/lib/', '/System/Library/')):
                # These may reside only in the dyld shared cache.
                result[name] = Path(name); continue
            expanded = name.replace('@loader_path', str(path.parent))
            candidates = ([Path(expanded)] if not expanded.startswith('@') else
                          [folder/Path(name).name for folder in locations])
            resolved = next((p for p in candidates if p.is_file()), None)
            if resolved is None: raise RuntimeError(f'Cannot resolve {name} used by {path}')
            result[name] = resolved.resolve()
        return result
    if sys.platform == 'win32':
        locations = [path.parent, *map(Path, search)]
        locations.extend(Path(p) for p in os.environ.get('PATH', '').split(os.pathsep) if p)
        locations.append(Path(os.environ['SystemRoot'])/'System32')
        result = {}
        for name in pe_dependencies(run(readobj, '--coff-imports', path)):
            if name.lower().startswith(('api-ms-win-', 'ext-ms-win-')):
                result[name] = Path(os.environ['SystemRoot'])/'System32'/name; continue
            resolved = next((p/name for p in locations if (p/name).is_file()), None)
            if resolved is None: raise RuntimeError(f'Cannot resolve {name} used by {path}')
            result[name] = resolved.resolve()
        return result
    raise RuntimeError('unsupported package host: '+sys.platform)


def bundle_runtime(library, worker, backend, search=(), readobj='llvm-readobj'):
    """Copy the transitive LLVM runtime and make lookup installation-relative."""
    import shutil
    queue = [Path(library), Path(worker)]
    seen = set()
    while queue:
        path = queue.pop()
        if path.resolve() in seen: continue
        seen.add(path.resolve())
        for name, resolved in dependencies(path, search, readobj).items():
            if not llvm_dependency(name): continue
            destination = backend/Path(name).name
            if destination.exists() and destination.read_bytes() != resolved.read_bytes():
                raise RuntimeError('conflicting LLVM library basename: '+destination.name)
            if not destination.exists(): shutil.copy2(resolved, destination)
            queue.append(resolved)
    for path in backend.iterdir():
        if sys.platform == 'linux':
            subprocess.run(['patchelf', '--set-rpath', '$ORIGIN', str(path)], check=True)
        elif sys.platform == 'darwin':
            deps = dependencies(path, search, readobj)
            for name in deps:
                if llvm_dependency(name):
                    subprocess.run(['install_name_tool', '-change', name,
                                    '@loader_path/'+Path(name).name, str(path)], check=True)
            if path.suffix == '.dylib':
                subprocess.run(['install_name_tool', '-id', '@rpath/'+path.name, str(path)], check=True)
            subprocess.run(['codesign', '--force', '--sign', '-', str(path)], check=True)
        # Windows LoadLibraryEx searches the library's directory; the worker's
        # executable directory is also its LLVM DLL directory. No PATH edits.


def clean_runtime_environment():
    excluded = {'LD_LIBRARY_PATH', 'LD_PRELOAD', 'DYLD_LIBRARY_PATH',
                'DYLD_FALLBACK_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'BALD_LTO_ADAPTER'}
    return {k:v for k,v in os.environ.items() if k not in excluded}
