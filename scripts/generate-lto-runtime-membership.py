#!/usr/bin/env python3
"""Regenerate exact ELF runtime membership from the pinned LLD.

This development tool requires LLVM's C library, not its C++ headers. Runtime
linking uses the checked-in packed data and does not require an LLVM SDK.
"""
import argparse
import ctypes
from pathlib import Path
import subprocess
import tempfile
from reference_lld import reference_lld

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'crates/bald-lto-runtime-symbols/runtime-data'


def generate(library, linker, directory):
    llvm = ctypes.CDLL(library)
    pointer = ctypes.c_void_p
    def api(name, result, arguments):
        function = getattr(llvm, name)
        function.restype, function.argtypes = result, arguments
        return function
    create = api('LLVMContextCreate', pointer, [])
    destroy_context = api('LLVMContextDispose', None, [pointer])
    buffer = api('LLVMCreateMemoryBufferWithMemoryRangeCopy', pointer, [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p])
    parse = api('LLVMParseIRInContext', ctypes.c_int, [pointer, pointer, ctypes.POINTER(pointer), ctypes.POINTER(pointer)])
    write = api('LLVMWriteBitcodeToFile', ctypes.c_int, [pointer, ctypes.c_char_p])
    destroy = api('LLVMDisposeModule', None, [pointer])
    names = (directory / 'candidates.txt').read_text().splitlines()
    profiles = (directory / 'profiles.txt').read_text().splitlines()
    membership = {name: 0 for name in names}
    context = create()
    try:
        with tempfile.TemporaryDirectory(prefix='bald-runtime-membership-') as temporary:
            root = Path(temporary)
            for bit, triple in enumerate(profiles):
                paths = []
                for index, name in enumerate(['_start', *names]):
                    text = f'target datalayout = "e"\ntarget triple = "{triple}"\ndefine void @"{name}"() {{ ret void }}\n'.encode()
                    module, error = pointer(), pointer()
                    if parse(context, buffer(text, len(text), b'libcall-probe'), ctypes.byref(module), ctypes.byref(error)):
                        raise RuntimeError(f'cannot parse probe for {name}')
                    path = root / f'{index:04}.bc'
                    if write(module, str(path).encode()):
                        raise RuntimeError(f'cannot write {path}')
                    destroy(module)
                    paths.append(path)
                result = subprocess.run(list(map(str, [linker, '--trace', '--lto-emit-llvm', '--lto-O0', '-r', paths[0], '--start-lib', *paths[1:], '--end-lib', '-o', root / 'out'])), capture_output=True, text=True, check=True)
                selected = set()
                for line in result.stdout.splitlines():
                    try:
                        index = int(Path(line).stem)
                    except ValueError:
                        continue
                    if index:
                        # ELF version parsing aliases z/OS's @@ names to an empty
                        # base symbol. These are absent from all supported profiles.
                        if not names[index - 1].startswith('@@'):
                            selected.add(names[index - 1])
                # LLVM <=21 uses these ARM half-conversion ABI names. Their
                # stable C runtime list is target-independent; constrain them.
                if triple.startswith('armv7-'):
                    selected.update(['__gnu_f2h_ieee', '__gnu_h2f_ieee'])
                for name in selected:
                    membership[name] |= 1 << bit
                print(f'{triple}: {len(selected)} symbols', flush=True)
    finally:
        destroy_context(context)
    (directory / 'membership.txt').write_text(''.join(f'{name} {bits:x}\n' for name, bits in sorted(membership.items())))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--libllvm', required=True, help='LLVM shared library exporting the C IR/bitcode APIs')
    parser.add_argument('--lld', type=Path, default=None)
    parser.add_argument('--output', type=Path, default=DATA, help='directory containing candidates.txt and profiles.txt')
    options = parser.parse_args()
    generate(options.libllvm, options.lld or reference_lld('ld.lld'), options.output)
