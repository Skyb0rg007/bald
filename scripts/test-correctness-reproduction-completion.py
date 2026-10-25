#!/usr/bin/env python3
"""F56: relocate actual captures and replay without the original input tree."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Reproduction(Audit):
    def test_f56_non_elf_outputs_and_reports_stay_inside_replay(self):
        import shutil
        for flavor in ['lld-link', 'ld64.lld']:
            original = self.root / 'original'
            original.mkdir()
            target = 'x86_64-windows-msvc' if flavor == 'lld-link' else 'arm64-apple-macos11'
            obj = self.obj('entry', '.text\n.globl entry\nentry:ret\n' if flavor == 'lld-link'
                           else '.text\n.globl _entry\n_entry:ret\n', target)
            captured = original / 'input é "quoted".o'
            captured.write_bytes(obj.read_bytes())
            capture = self.root / 'capture.tar'
            if flavor == 'lld-link':
                flags = ['/dll', '/entry:entry', '/subsystem:console', '/nodefaultlib', '/export:entry',
                         '/debug:full', '/pdb:' + str(original / 'debug.pdb'),
                         '/implib:' + str(original / 'audit.lib'), '/map:' + str(original / 'image.map')]
                reports = ['image', 'debug.pdb', 'audit.lib', 'image.map']
            else:
                flags = ['-arch', 'arm64', '-dylib', '-platform_version', 'macos', '11', '11',
                         '-install_name', '/audit', '-no_uuid', '-map', str(original / 'image.map')]
                reports = ['image', 'image.map']
            result, _ = self.link(flavor, [captured], [*flags, '--reproduce=' + str(capture)], output='original/image')
            self.assertEqual(result.returncode, 0, result.stderr)
            relocated = self.root / 'relocated'
            relocated.mkdir()
            with tarfile.open(capture) as archive_file:
                archive_file.extractall(relocated, filter='data')
            response = next(relocated.rglob('response.txt'))
            original.rename(self.root / 'hidden')
            original.mkdir()
            for name in reports:
                (original / name).write_bytes(b'original destination sentinel')
            result = subprocess.run([self.root / flavor, '--no-fork', '@response.txt'], cwd=response.parent,
                                    env=dict(os.environ, BALD_CACHE='off'), capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in reports:
                self.assertEqual((original / name).read_bytes(), b'original destination sentinel', (flavor, name))
                self.assertTrue((response.parent / name).is_file(), (flavor, name))
            shutil.rmtree(original)
            shutil.rmtree(self.root / 'hidden')
            shutil.rmtree(relocated)

    def test_f56_scripts_donor_thin_member_and_failure_repair(self):
        for flavor in ['bald', 'ld.lld']:
            for broken in [False, True]:
                original = self.root / 'original'
                original.mkdir(exist_ok=True)
                inputs = original / 'inputs é "quoted"'
                (inputs / 'donor').mkdir(parents=True)
                (inputs / 'member').mkdir()
                main = self.obj('main', '.text\n.globl _start\n_start:call member\nmov %eax,%edi\nadd $donor,%edi\nmov $60,%eax\nsyscall\n')
                (original / 'main.o').write_bytes(main.read_bytes())
                main = original / 'main.o'
                donor = self.obj('donor', '.globl donor\n.set donor,7\n')
                member_source = '.text\n.globl member\n.type member,@function\nmember:' + ('call missing\n' if broken else '') + 'mov $37,%eax\nret\n'
                member = self.obj('member', member_source)
                (inputs / 'donor/item.o').write_bytes(donor.read_bytes())
                (inputs / 'member/item.o').write_bytes(member.read_bytes())
                (inputs / 'member/alias.o').symlink_to('item.o')
                archive = original / 'libpayload.a'
                self.checked(['llvm-ar', 'rcsT', archive, inputs / 'member/alias.o'])
                (original / 'include.ld').write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } }\n')
                (original / 'link.ld').write_text('INCLUDE include.ld\nINPUT ( libpayload.a )\n')
                (original / 'retain.txt').write_text('_start\nmember\ndonor\n')
                (original / 'args.rsp').write_text(shlex.join([str(main), '-L' + str(original),
                    '-T' + str(original / 'link.ld'), ('-R' if flavor == 'bald' else '--just-symbols=') + str(inputs / 'donor/item.o'),
                    '-R' + str(original), '--retain-symbols-file=' + str(original / 'retain.txt'),
                    '-Map=' + str(original / 'image.map'), '-o', str(original / 'image')]))
                capture = self.root / 'capture.tar'
                result = subprocess.run([self.root / flavor, '--no-fork', '--threads=1', '--reproduce=' + str(capture),
                                         '@' + str(original / 'args.rsp')], cwd=original,
                                        env=dict(os.environ, BALD_CACHE='off'), capture_output=True, timeout=30)
                self.assertEqual(result.returncode == 0, not broken, (flavor, broken, result.stderr))
                self.assertTrue(capture.exists(), result.stderr)
                relocated = self.root / 'relocated'
                relocated.mkdir(exist_ok=True)
                with tarfile.open(capture) as archive_file:
                    archive_file.extractall(relocated, filter='data')
                response = next(relocated.rglob('response.txt'))
                # Make every original input inaccessible at its captured path.
                hidden = self.root / 'hidden'
                original.rename(hidden)
                original.mkdir()
                sentinel = original / 'image'
                sentinel.write_bytes(b'original destination sentinel')
                def replay():
                    return subprocess.run([self.root / flavor, '--no-fork', '@response.txt'], cwd=response.parent,
                                          env=dict(os.environ, BALD_CACHE='off'), capture_output=True, timeout=30)
                result = replay()
                self.assertEqual(result.returncode == 0, not broken, (flavor, broken, result.stderr))
                self.assertEqual(sentinel.read_bytes(), b'original destination sentinel')
                if broken:
                    self.assertIn(b'missing', result.stderr)
                    members = list(response.parent.rglob('alias.o')) + list(response.parent.rglob('member/item.o'))
                    self.assertTrue(members)
                    source = response.parent / 'repair.s'
                    source.write_text(member_source.replace('call missing\n', ''))
                    for obj in members:
                        self.checked(['clang', '-c', source, '-o', obj])
                    result = replay()
                    self.assertEqual(result.returncode, 0, result.stderr)
                output = response.parent / 'image'
                self.assertEqual(self.tool([output]).returncode, 44)
                self.assertEqual(replay().returncode, 0)
                self.assertEqual(sentinel.read_bytes(), b'original destination sentinel')
                import shutil
                shutil.rmtree(original)
                shutil.rmtree(hidden)
                shutil.rmtree(relocated)


if __name__ == '__main__':
    unittest.main()
