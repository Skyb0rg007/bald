"""Native PE application-corpus helpers; no compilation in timed samples."""
from __future__ import annotations

import ctypes
import hashlib
import json
from pathlib import Path
import subprocess

from script_support import sha256_file as sha256

SCHEMA = "bald.windows-application-link"


def save(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def json_digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def source_inventory(repo: Path) -> dict[str, str | None]:
    """Hash the tracked and new files that can change a Bald build.

    Byte hashes catch transferred edits even when their mtimes move
    backwards; deleted files map to None.
    """
    names = subprocess.check_output([
        'git', '-C', str(repo), 'ls-files', '-z', '--cached', '--others', '--exclude-standard',
        '--', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain*', '.cargo', 'crates', 'third-party',
    ]).decode().split('\0')
    return {name: sha256(repo / name) if (repo / name).is_file() else None
            for name in sorted(set(filter(None, names)))}


def read_text(path: Path) -> str:
    data = path.read_bytes()
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


def arguments(text: str) -> list[str]:
    parse = ctypes.windll.shell32.CommandLineToArgvW
    parse.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    parse.restype = ctypes.POINTER(ctypes.c_wchar_p)
    count = ctypes.c_int()
    # Response files additionally delimit arguments with newlines; the Win32
    # command-line API only recognizes spaces/tabs. Windows paths cannot
    # contain CR/LF, so normalize them before applying its quoting rules.
    pointer = parse('response ' + text.replace('\r', ' ').replace('\n', ' '), ctypes.byref(count))
    if not pointer:
        raise ctypes.WinError()
    try:
        return [pointer[i] for i in range(1, count.value)]
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = ctypes.c_void_p
        free(pointer)


def expand(values: list[str], cwd: Path, active: frozenset[Path] = frozenset()) -> list[str]:
    out = []
    for value in values:
        if value.startswith('@'):
            path = (cwd / value[1:]).resolve()
            if path in active:
                raise ValueError(f"Response-file cycle: {path}")
            out.extend(expand(arguments(read_text(path)), cwd, active | {path}))
        else:
            out.append(value)
    return out


def option(value: str) -> tuple[str, str] | None:
    if value.startswith(('/', '-')):
        key, _, payload = value[1:].partition(':')
        return key.lower(), payload
    return None


def output_path(values: list[str], cwd: Path) -> Path | None:
    outputs = [payload for value in values if (item := option(value))
               and item[0] == 'out' and (payload := item[1])]
    if len(outputs) > 1:
        raise ValueError('Ambiguous linker output')
    return (cwd / outputs[0]).resolve() if outputs else None


def record(path: Path) -> dict:
    stat = path.stat()
    return {'path': str(path), 'bytes': stat.st_size, 'sha256': sha256(path)}


def output_artifacts(executable: Path) -> list[dict]:
    required = [executable, Path(str(executable) + '.pdb')]
    optional = [Path(str(executable) + suffix) for suffix in ('.lib', '.manifest')]
    return [record(path) for path in [*required, *[p for p in optional if p.is_file()]]]


def content_identity(records: list[dict]) -> str:
    digest = hashlib.sha256()
    for item in sorted(records, key=lambda item: item['path']):
        digest.update(json.dumps(item, sort_keys=True).encode() + b'\n')
    return digest.hexdigest()


def snapshot(paths: list[Path]) -> list[tuple[str, int, int]]:
    return [(str(p), p.stat().st_size, p.stat().st_mtime_ns) for p in paths]


def verify_inputs(manifest: dict) -> None:
    if manifest.get('schema') != SCHEMA or not manifest.get('prepared'):
        raise ValueError('Workload has not completed preparation')
    for item in manifest['inputs']:
        path = Path(item['path'])
        if path.stat().st_size != item['bytes'] or sha256(path) != item['sha256']:
            raise ValueError(f"Captured input changed: {path}")
    if content_identity(manifest['inputs']) != manifest['input_content_sha256']:
        raise ValueError('Invalid corpus input identity')


def replay_arguments(values: list[str], output: Path, arm: str) -> list[str]:
    """Change only output locations and documented linker-specific controls."""
    out = []
    for value in values:
        item = option(value)
        if item and item[0] in ('out', 'pdb', 'implib'):
            continue
        # Repro/side-output flags must be captured explicitly, never overwrite a
        # compiler-owned artifact while replaying a link.
        if item and item[0] in ('linkrepro', 'reproduce', 'map', 'order', 'incremental', 'pdbstripped'):
            if item[0] == 'incremental' and item[1].lower() == 'no':
                out.append(value)
                continue
            raise ValueError(f'Unsupported captured replay control: {value}')
        out.append(value)
    out += [f'/OUT:{output}', f'/PDB:{output}.pdb']
    if any(option(v) and option(v)[0] == 'implib' for v in values):
        out.append(f'/IMPLIB:{output}.lib')
    if arm.startswith('rad'):
        out += ['/rad_env_lib:no', '/rad_time_stamp:1785646800',
                '/rad_large_pages' if arm == 'rad-large-pages' else '/rad_large_pages:no']
    return out


def response(path: Path, values: list[str]) -> None:
    path.write_text('\n'.join(subprocess.list2cmdline([value]) for value in values) + '\n', encoding='utf-8')
