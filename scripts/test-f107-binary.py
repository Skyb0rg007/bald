#!/usr/bin/env python3
"""F107: binary-input names retain original byte spelling across link routes."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tarfile
import unittest
from script_support import require_linux_x86_64
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())


class BinaryNames(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)

    def test_names_values_payloads_and_collisions(self):
        with tempfile.TemporaryDirectory(prefix='bald-f107-') as tmp:
            root = Path(tmp)
            def run(args, cache='0', ok=True):
                p = subprocess.run(args, cwd=root, env=dict(os.environ, BALD_CACHE=cache),
                                   capture_output=True, timeout=90)
                if ok:
                    self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
                return p
            lld = reference_lld('ld.lld')
            (root/'ld.lld').symlink_to(BALD)
            drivers = [[BALD, '--no-fork', '--threads=1'], [str(root/'ld.lld'), '--no-fork', '--threads=1'], [os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')], [lld]]
            for spelling in ['blob', './blob', 'a-b.bin', 'é😀', str(root / 'absolute.bin')]:
                for payload in [b'', bytes([23, 41, 59]), b'\xcf\xfa\xed\xfe']:
                    Path(root / spelling).write_bytes(payload)
                    stem = ''.join(chr(b) if chr(b).isascii() and chr(b).isalnum() else '_'
                                   for b in spelling.encode())
                    names = [f'_binary_{stem}_{suffix}' for suffix in ['start', 'end', 'size']]
                    (root / 'main.s').write_text(f'''.globl _start
_start:
 mov ${names[2]}, %edi
 lea {names[1]}(%rip), %rax
 lea {names[0]}(%rip), %rcx
 sub %rcx, %rax
 cmp %rax, %rdi
 jne 1f
'''+''.join(f' cmpb ${byte}, {i}(%rcx)\n jne 1f\n' for i, byte in enumerate(payload))+(' movzbl (%rcx), %edi\n' if payload else '')+''' mov $60, %eax
 syscall
1: mov $99, %edi
 mov $60, %eax
 syscall
''')
                    run(['clang', '-c', 'main.s', '-o', 'main.o'])
                    for driver in drivers:
                        with self.subTest(spelling=spelling, payload=payload, driver=driver):
                            run([*driver, '-m', 'elf_x86_64', '-r', '-b', 'binary', spelling, '-o', 'blob.o'])
                            table = run(['readelf', '-sW', 'blob.o']).stdout.decode()
                            for name in names:
                                line = next(line for line in table.splitlines() if line.endswith(' '+name))
                                fields = line.split()
                                self.assertEqual(fields[3:6], ['OBJECT' if driver[0] == lld else 'NOTYPE', 'GLOBAL', 'DEFAULT'])
                                self.assertEqual(int(fields[1], 16), 0 if name == names[0] else len(payload))
                                self.assertEqual(fields[6] == 'ABS', name == names[2])
                            run(['ar', 'rcs', 'blob.a', 'blob.o'])
                            (root/'input.ld').write_text('INPUT(blob.a)')
                            for route in [['blob.o'], ['blob.a'], ['input.ld'], ['-b', 'binary', spelling]]:
                                flags = ['-m', 'elf_x86_64', 'main.o', *route]
                                for _ in range(2):
                                    cache = str(root/'cache')
                                    run([*driver, *flags, '-o', 'out'], cache)
                                    self.assertEqual(subprocess.run([root/'out']).returncode, payload[0] if payload else 0)
                                    run([*driver, *flags, '-o', 'fresh'])
                                    self.assertEqual((root/'out').read_bytes(), (root/'fresh').read_bytes())
                            (root/'blob.a').unlink()
            # Rename/payload edits must rebind user-visible names, even when
            # the new spelling has the same length or the same mangled stem.
            previous = None
            for name, payload in [('rename-a', b'abc'), ('rename-b', b'def'),
                                  ('rename_b', b'ghi'), ('rename_b', b'longer')]:
                if previous and previous != name:
                    (root/previous).unlink()
                (root/name).write_bytes(payload)
                args = [BALD, '--no-fork', '--stats', '-m', 'elf_x86_64', '-r', '-b', 'binary', name]
                run([*args, '-o', 'out'], str(root/'renames'))
                run([*args, '-o', 'fresh'])
                self.assertEqual((root/'out').read_bytes(), (root/'fresh').read_bytes())
                previous = name
            # Reproduction must relocate lookup paths while keeping symbol spelling.
            (root/'sub').mkdir()
            for spelling in [str(root/'é.bin'), './relative.bin', 'sub/../parent.bin',
                             'glob[*?]=é.bin', 'space name.bin']:
                Path(root/spelling).write_bytes(b'payload')
                run([BALD, '--no-fork', '-m', 'elf_x86_64', '-r', '-b', 'binary', spelling,
                     '--reproduce=repro.tar', '-o', 'original.o'])
                with tarfile.open(root/'repro.tar') as archive:
                    archive.extractall(root/'replay', filter='data')
                replay = root/'replay/repro'
                p = subprocess.run([BALD, '--no-fork', '@response.txt'], cwd=replay,
                                   env=dict(os.environ, BALD_CACHE='0'), capture_output=True, timeout=90)
                self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
                self.assertEqual((root/'original.o').read_bytes(), (replay/'original.o').read_bytes())
            # Pre-existing remaps must archive the selected bytes, while the
            # generated exact rule takes precedence over the old destination.
            (root/'mapped-source').write_bytes(b'remapped payload')
            run([BALD, '--no-fork', '-m', 'elf_x86_64', '-r', '-b', 'binary',
                 '--remap-inputs=missing-original=mapped-source', 'missing-original',
                 '--reproduce=mapped.tar', '-o', 'mapped.o'])
            with tarfile.open(root/'mapped.tar') as archive:
                archive.extractall(root/'mapped-replay', filter='data')
            replay = root/'mapped-replay/mapped'
            p = subprocess.run([BALD, '--no-fork', '@response.txt'], cwd=replay,
                               env=dict(os.environ, BALD_CACHE='0'), capture_output=True, timeout=90)
            self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
            self.assertEqual((root/'mapped.o').read_bytes(), (replay/'mapped.o').read_bytes())
            # A logical absolute input can already occupy the generated alias
            # namespace; replay must retain that object and the binary bytes.
            (root/'chroot/.bald-binary-inputs').mkdir(parents=True)
            (root/'chroot/.bald-binary-inputs/0').write_bytes((root/'main.o').read_bytes())
            (root/'chroot/inputs').mkdir()
            (root/'chroot/inputs/payload').write_bytes(b'namespace collision')
            run([BALD, '--no-fork', '--chroot', str(root/'chroot'), '-m', 'elf_x86_64', '-r',
                 '/.bald-binary-inputs/0', '-b', 'binary', '/inputs/payload',
                 '--reproduce=reserved.tar', '-o', 'reserved.o'])
            with tarfile.open(root/'reserved.tar') as archive:
                archive.extractall(root/'reserved-replay', filter='data')
            replay = root/'reserved-replay/reserved'
            p = subprocess.run([BALD, '--no-fork', '@response.txt'], cwd=replay,
                               env=dict(os.environ, BALD_CACHE='0'), capture_output=True, timeout=90)
            self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
            self.assertEqual((root/'reserved.o').read_bytes(), (replay/'reserved.o').read_bytes())
            for name in ['a-b', 'a_b']:
                (root/name).write_bytes(b'x')
            for driver in drivers:
                p = run([*driver, '-m', 'elf_x86_64', '-r', '-b', 'binary', 'a-b', 'a_b', '-o', 'collision'], ok=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn(b'_binary_a_b_start', p.stderr)
            # Native path bytes are preserved, including non-UTF-8 filenames.
            fd = os.open(os.fsencode(root)+b'/\xff', os.O_CREAT | os.O_WRONLY, 0o600)
            os.write(fd, b'raw filename payload')
            os.close(fd)
            p = run([BALD.encode(), b'--no-fork', b'-m', b'elf_x86_64', b'-r',
                     b'-b', b'binary', b'\xff', b'-o', b'raw.o'])
            self.assertEqual((root/'raw.o').read_bytes()[:4], b'\x7fELF')

if __name__ == '__main__':
    unittest.main()
