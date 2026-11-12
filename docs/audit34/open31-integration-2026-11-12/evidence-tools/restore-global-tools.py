#!/usr/bin/env python3
"""Restore authenticated lost functional SDKs and transparent tool launchers.

Gxx launcher bytes are exact retained originals. The original global ar and
i686 launcher bytes were not retained; their explicit reconstructed launchers
only select installed real tools/plugins/search paths. No fixture/result or
compiler optimization flags are changed. Never creates plain gcc/g++ shims.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import urllib.request

ROOT = Path('/workspace/bald')
GXX_RECEIPT = ROOT / 'docs/audit34/open46-2026-11-11/functional-evidence/provenance/gxx-sdk.json'
I686_PLAN = Path('/tmp/open46-i686-package-plan.json')
GXX = Path('/dev/shm/current-open-gxx')
I686 = Path('/dev/shm/open46-i686-gcc')
AR = Path('/dev/shm/open-count-cdc-ar/bin/ar')
LLVMGOLD = '/workspace/.bald-tools/llvm/usr/lib/llvm-19/lib/LLVMgold.so'
GCCGOLD = '/usr/lib/gcc/x86_64-linux-gnu/14/liblto_plugin.so'
MINGW_AS = '/workspace/.bald-tools/mingw/usr/bin/i686-w64-mingw32-as'

def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')

def install_package(url, digest, expected_size, namespace, sdk, receipts):
    downloads = namespace / 'downloads'
    downloads.mkdir(parents=True, exist_ok=True)
    package = downloads / url.rsplit('/', 1)[-1]
    if package.exists():
        assert package.stat().st_size == expected_size and sha(package) == digest, package
    else:
        temporary = package.with_suffix(package.suffix + '.partial')
        assert not temporary.exists(), temporary
        with urllib.request.urlopen(url, timeout=120) as response, temporary.open('xb') as output:
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
        assert temporary.stat().st_size == expected_size and sha(temporary) == digest, url
        temporary.rename(package)
    sdk.mkdir(parents=True, exist_ok=True)
    command = ['dpkg-deb', '-x', str(package), str(sdk)]
    subprocess.run(command, check=True)
    receipts.append(dict(url=url, expected_sha256=digest, actual_sha256=sha(package),
                         bytes=package.stat().st_size, extraction_command=command))

def install_wrapper(path, text, expected, provenance, wrappers):
    data = text.encode()
    digest = hashlib.sha256(data).hexdigest()
    assert expected is None or digest == expected, path
    if path.exists() or path.is_symlink():
        assert path.is_file() and not path.is_symlink() and path.read_bytes() == data, path
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    path.chmod(0o755)
    wrappers[str(path)] = dict(sha256=sha(path), text=text, provenance=provenance,
                               original_byte_identity_verified=expected is not None)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', default='/tmp/open31-global-tools-restoration.json')
    args = parser.parse_args()
    destination = Path(args.receipt)
    assert not destination.exists(), 'Preserve all attempts; choose a fresh --receipt.'
    gxx = json.loads(GXX_RECEIPT.read_text())
    i686 = json.loads(I686_PLAN.read_text())
    assert sha(GXX_RECEIPT) == '947c251deb600e5aa1ad12bf720b2c118b57d42406097c366b88f0fcfb79c3fb'
    for name in ['/usr/bin/ar', LLVMGOLD, GCCGOLD, MINGW_AS,
                 '/workspace/.bald-tools/llvm/usr/lib/llvm-19/bin/clang',
                 '/workspace/.bald-tools/llvm/usr/lib/llvm-19/bin/clang++']:
        assert Path(name).is_file(), name
    facts = dict(status='restoring', packages=[], wrappers={},
                 retained_gxx_receipt_sha256=sha(GXX_RECEIPT), i686_plan_sha256=sha(I686_PLAN),
                 script_sha256=sha(__file__), authentic_tool_execution_only=True,
                 original_ar_i686_wrapper_bytes_unavailable=True)
    save(destination, facts)
    try:
        for package in gxx['packages']:
            install_package(package['download'], package['sha256'], package['bytes'], GXX, GXX / 'sdk', facts['packages'])
        for package in i686.values():
            install_package('https://deb.debian.org/debian/' + package['Filename'],
                            package['SHA256'], int(package['Size']), I686, I686 / 'sdk', facts['packages'])
        for path, identity in gxx['actual_tools'].items():
            assert Path(path).is_file() and sha(path) == identity['sha256'], path
        # These are the three exact historical names; native plain g++ was
        # never replaced. Conditional clang launchers pass native argv intact.
        for name, wrapper in gxx['transparent_relocation_wrappers'].items():
            install_wrapper(Path(name), wrapper['text'], wrapper['sha256'],
                            str(GXX_RECEIPT), facts['wrappers'])
        (GXX / 'sdk-receipt.json').write_bytes(GXX_RECEIPT.read_bytes())
        driver = I686 / 'sdk/usr/bin/i686-w64-mingw32-gcc-posix'
        compiler_dir = I686 / 'sdk/usr/lib/gcc/i686-w64-mingw32/12-posix'
        assert driver.is_file() and (compiler_dir / 'cc1').is_file()
        i686_wrapper = (
            '#!/bin/sh\n'
            'exec /dev/shm/open46-i686-gcc/sdk/usr/bin/i686-w64-mingw32-gcc-posix '
            '-B/dev/shm/open46-i686-gcc/sdk/usr/lib/gcc/i686-w64-mingw32/12-posix/ '
            '-B/workspace/.bald-tools/mingw/usr/bin/ "$@"\n'
        )
        install_wrapper(I686 / 'bin/i686-w64-mingw32-gcc', i686_wrapper, None,
                        'Transparent reconstructed launcher; real hash-verified GCC12 driver/cc1, installed GNU assembler. Original launcher text unavailable.',
                        facts['wrappers'])
        # Select the real BFD archive plugin from input magic. Forward every
        # original ar argument and return its real exit status unmodified.
        ar_wrapper = '''#!/usr/bin/python3
import pathlib,sys,subprocess,json,os
llvm=False
for arg in sys.argv[1:]:
 p=pathlib.Path(arg)
 if p.suffix in ['.o','.obj'] and p.is_file():
  with p.open('rb') as f:magic=f.read(4)
  llvm |= magic in [b'BC\\xc0\\xde',b'\\xde\\xc0\\x17\\x0b']
plugin='/workspace/.bald-tools/llvm/usr/lib/llvm-19/lib/LLVMgold.so' if llvm else '/usr/lib/gcc/x86_64-linux-gnu/14/liblto_plugin.so'
cmd=['/usr/bin/ar','--plugin='+plugin,*sys.argv[1:]]
r=subprocess.run(cmd,capture_output=True)
with open('/dev/shm/open-count-cdc-ar/invocations.jsonl','a') as log:log.write(json.dumps(dict(cwd=os.getcwd(),command=cmd,rc=r.returncode,stdout=r.stdout.decode(errors='replace'),stderr=r.stderr.decode(errors='replace')))+'\\n')
sys.stdout.buffer.write(r.stdout);sys.stderr.buffer.write(r.stderr);raise SystemExit(r.returncode)
'''
        install_wrapper(AR, ar_wrapper, None,
                        'Transparent reconstructed launcher derived from retained authentic GCC13 ar wrapper, selecting installed GCC14 for default native compiler and LLVM19 for LLVM bitcode. Original global launcher text unavailable.',
                        facts['wrappers'])
        names = ['/usr/bin/ar', LLVMGOLD, GCCGOLD, MINGW_AS, str(driver), str(compiler_dir / 'cc1')]
        facts['underlying_tool_hashes'] = {name: sha(name) for name in names}
        versions = []
        for name in [str(AR), str(driver), str(I686 / 'bin/i686-w64-mingw32-gcc'),
                     str(GXX / 'bin/x86_64-w64-mingw32-g++'), str(GXX / 'bin/clang++')]:
            command = [name, '--version']
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            versions.append(dict(command=command, rc=result.returncode,
                                 stdout=result.stdout.decode(errors='replace'), stderr=result.stderr.decode(errors='replace')))
            assert result.returncode == 0, versions[-1]
        facts['version_commands'] = versions
        facts['status'] = 'restored real tools; functional audit execution still required'
        facts['runtime_WINEPATH'] = gxx['runtime_WINEPATH']
        facts['native_gcc_and_gxx_unchanged'] = not (I686 / 'bin/gcc').exists() and not (GXX / 'bin/g++').exists()
        assert facts['native_gcc_and_gxx_unchanged']
    except BaseException as error:
        facts['status'] = 'failed; retain partial SDKs and receipt'
        facts['error'] = repr(error)
        raise
    finally:
        save(destination, facts)
    print(json.dumps(dict(status=facts['status'], receipt=str(destination), wrappers=list(facts['wrappers']))))

if __name__ == '__main__':
    main()
