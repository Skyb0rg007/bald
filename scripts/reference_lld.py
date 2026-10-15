"""The reference LLD that bald's tests compare against.

Every reference comparison uses one LLD: the pinned Rust toolchain's rust-lld
(rust-toolchain.toml), or BALD_REFERENCE_LLD (a rust-lld path; a relative one
is under the workspace root) when set. A toolchain bump moves the reference. rust-lld picks its driver from argv[0], so
the flavors are links (copies on Windows) named after it, in one directory
under the target directory. crates/bald-test-support-lld is the Rust twin.
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
FLAVORS = ('ld.lld', 'lld-link', 'wasm-ld', 'ld64.lld')
MINIMUM_MAJOR = 23
EXE = '.exe' if os.name == 'nt' else ''


def rust_lld():
    """BALD_REFERENCE_LLD, else the pinned toolchain's rust-lld."""
    if os.environ.get('BALD_REFERENCE_LLD'):
        # A relative path names a file under the workspace root, as in the
        # Rust twin, whatever directory the caller runs from.
        path = (ROOT / os.environ['BALD_REFERENCE_LLD']).resolve()
        if not path.is_file():
            raise SystemExit(f'BALD_REFERENCE_LLD={path} is not a file')
        return path
    rustc = os.environ.get('RUSTC', 'rustc')

    def run(*args):
        try:
            return subprocess.run([rustc, *args], cwd=ROOT, check=True,
                                  capture_output=True, text=True).stdout
        except (OSError, subprocess.CalledProcessError) as error:
            detail = getattr(error, 'stderr', None) or error
            raise SystemExit(f'cannot ask {rustc} for the pinned toolchain\'s rust-lld '
                             f'({str(detail).strip()}); install the toolchain in '
                             f'rust-toolchain.toml or set BALD_REFERENCE_LLD to a rust-lld '
                             f'of LLD {MINIMUM_MAJOR} or newer') from None
    sysroot = run('--print', 'sysroot').strip()
    host = re.search(r'^host: (\S+)', run('-vV'), re.M).group(1)
    path = Path(sysroot, 'lib', 'rustlib', host, 'bin', 'rust-lld' + EXE)
    if not path.is_file():
        raise SystemExit(f'the reference LLD {path} is missing; the pinned Rust toolchain ships it '
                         f'(or set BALD_REFERENCE_LLD to a rust-lld of LLD {MINIMUM_MAJOR} or newer)')
    return path


_DIR = None


def reference_lld_dir():
    """A directory holding every flavor under its usual name, for PATH or -B."""
    global _DIR
    if _DIR is None:
        lld = rust_lld()
        stat = lld.stat()
        key = hashlib.sha256(f'{lld}\0{stat.st_size}\0{stat.st_mtime_ns}'.encode()).hexdigest()[:16]
        # Absolute, as cargo resolves a relative CARGO_TARGET_DIR against the
        # caller's directory: harnesses run the flavors with other cwds.
        target = Path(os.path.abspath(os.environ.get('CARGO_TARGET_DIR') or ROOT / 'target'))
        directory = target / 'reference-lld' / key
        if not directory.is_dir():
            directory.parent.mkdir(parents=True, exist_ok=True)
            staging = directory.parent / f'.staging-{os.getpid()}'
            shutil.rmtree(staging, ignore_errors=True)
            staging.mkdir()
            for flavor in FLAVORS:
                if os.name == 'nt':
                    shutil.copy2(lld, staging / (flavor + EXE))
                else:
                    (staging / flavor).symlink_to(lld)
            try:
                staging.rename(directory)
            except OSError:
                # Another process published the directory first.
                shutil.rmtree(staging, ignore_errors=True)
                if not directory.is_dir():
                    raise
        version = subprocess.run([directory / ('ld.lld' + EXE), '--version'],
                                 capture_output=True, text=True).stdout
        match = re.search(r'LLD (\d+)\.', version)
        if not match or int(match.group(1)) < MINIMUM_MAJOR:
            raise SystemExit(f'the reference LLD {lld} reports {version.strip()!r}; '
                             f'tests expect LLD {MINIMUM_MAJOR} or newer')
        _DIR = directory
    return _DIR


def reference_lld(flavor):
    """The reference LLD's executable for `flavor` (ld.lld, lld-link, wasm-ld, ld64.lld)."""
    assert flavor in FLAVORS, flavor
    return str(reference_lld_dir() / (flavor + EXE))


def linker_version(path):
    """The first line `path --version` prints, to record beside results."""
    # Popen, not run: benchmark tests stand in for subprocess.run.
    with subprocess.Popen([str(path), '--version'], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as process:
        stdout, stderr = process.communicate()
    lines = (stdout or stderr).splitlines()
    return lines[0].strip() if process.returncode == 0 and lines else None


if __name__ == '__main__':
    import sys
    print(reference_lld(sys.argv[1]) if len(sys.argv) > 1 else reference_lld_dir())
