#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Observe glibc policy in real native and Wasm entry points, in child processes."""
import argparse
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

import bench_env


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path, nargs='?', default=Path('target/release'))
    a = p.parse_args()
    if sys.platform != 'linux' or platform.libc_ver()[0] != 'glibc':
        print('SKIP: process heap policy requires Linux/glibc')
        return
    directory = a.directory.resolve()
    with tempfile.TemporaryDirectory(prefix='bald-heap-policy-') as temporary:
        root = Path(temporary)
        source, probe, log = root/'probe.c', root/'probe.so', root/'calls'
        source.write_text('''#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int mallopt(int option, int value) {
  int (*next)(int, int) = dlsym(RTLD_NEXT, "mallopt");
  const char *name = option == M_MMAP_THRESHOLD ? "mmap" :
                     option == M_TRIM_THRESHOLD ? "trim" :
                     option == M_ARENA_MAX ? "arena" : "other";
  char line[80];
  int length = snprintf(line, sizeof(line), "%s=%d\\n", name, value);
  int fd = open(getenv("HEAP_POLICY_LOG"), O_WRONLY|O_CREAT|O_APPEND, 0600);
  if (fd < 0 || write(fd, line, length) != length) _exit(99);
  close(fd);
  return next(option, value);
}
''')
        subprocess.run(['cc', '-shared', '-fPIC', '-O2', source, '-ldl', '-o', probe], check=True)
        alias = root/'wasm-ld'
        alias.symlink_to(directory/'bald')
        version_cases = [(directory/'bald-wasm', []),
                         (directory/'bald', ['-flavor', 'wasm']),
                         (directory/'bald', ['-mwasm32']),
                         (directory/'bald', ['-m', 'wasm64']),
                         (alias, []),
                         (directory/'bald', [])]
        cases = [(binary, [*arguments, '--version'], False) for binary, arguments in version_cases]
        native_source, native_object = root/'entry.c', root/'entry.o'
        native_source.write_text('int entry(void) { return 0; }\n')
        subprocess.run(['cc', '-c', native_source, '-o', native_object], check=True)
        for binary in ('bald', 'bald-elf'):
            cases.append((directory/binary, ['--no-fork', '-e', 'entry', native_object, '-o', root/'native'], True))
        for binary, arguments, native in cases:
            log.unlink(missing_ok=True)
            env = {**bench_env.controlled_environment(), 'LD_PRELOAD': str(probe),
                   'HEAP_POLICY_LOG': str(log)}
            subprocess.run([str(binary), *arguments], env=env, check=True,
                           capture_output=True, text=True, timeout=10)
            # Requiring both retention calls proves the observer ran; a static
            # executable ignoring LD_PRELOAD must not silently pass this test.
            expected = ['mmap=1073741824', 'trim=2147483647']
            if native:
                expected.append('arena=1')
            assert log.read_text().splitlines() == expected, (binary, arguments, log.read_text())
        obj = root/'native.o'
        obj.write_bytes(b'\0asm\x01\0\0\0\0\x09\x07linking\x02')
        bitcode = root/'later.o'
        bitcode.write_bytes(b'BC\xc0\xde')  # Deliberately invalid, but may require LLVM.
        for mixed, serial in ((False, False), (True, False), (True, True)):
            log.unlink(missing_ok=True)
            output = root/'output.wasm'
            output.write_bytes(b'previous output')
            env = {**bench_env.controlled_environment(), 'LD_PRELOAD': str(probe),
                   'HEAP_POLICY_LOG': str(log)}
            result = subprocess.run([str(directory/'bald-wasm'), '--no-entry', str(obj),
                                     *([str(bitcode)] if mixed else []),
                                     *(['--threads=8', '--thinlto-jobs=1'] if serial else []),
                                     '-o', str(output)],
                                    env=env, capture_output=True, text=True, timeout=30)
            assert (result.returncode != 0) == mixed, result.stderr
            expected = ['mmap=1073741824', 'trim=2147483647']
            if mixed:
                assert output.read_bytes() == b'previous output'
            if not mixed or serial:
                expected.append('arena=1')
            assert log.read_text().splitlines() == expected, (mixed, serial, log.read_text())
        print(f'PASS: {len(cases)+3} native/Wasm process heap policy checks')


if __name__ == '__main__':
    main()
