#!/usr/bin/env python3
"""SDK-free synthetic storage and weak-fallback edit regressions."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('lld-link')
TRACE = []


class Contracts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-f10-f22-')
        self.addCleanup(tmp.cleanup)
        # llvm-ar mixes getcwd's physical spelling with the absolute archive
        # path when making thin member names. /var -> /private/var otherwise
        # produces an archive that even llvm-ar cannot read back.
        self.root = Path(tmp.name).resolve()
        self.driver = self.root / 'lld-link'
        self.driver.symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE=str(self.root / 'cache'))

    def tool(self, *args, fresh=False):
        env = dict(self.env, BALD_CACHE='0') if fresh else self.env
        p = subprocess.run(list(map(str, args)), cwd=self.root, env=env,
                           capture_output=True, text=True, timeout=90)
        self.assertEqual(p.returncode, 0, (args, p.stderr))
        return p.stderr

    def cc(self, name, source, arch, abi='gnu'):
        (self.root / (name + '.c')).write_text(source)
        self.tool('clang', '-target', arch + '-windows-' + abi, '-O1', '-c', name + '.c', '-o', name + '.o')
        return name + '.o'

    def link(self, objects, flags=(), reference=False, fresh=False):
        out = 'reference.exe' if reference else 'fresh.exe' if fresh else 'out.exe'
        self.last_log = self.tool(LLD if reference else self.driver,
                  *([] if reference else ['--no-fork', '--threads=1', '--stats']),
                  '/nodefaultlib', '/safeseh:no', '/entry:entry', '/subsystem:console',
                  *flags, *objects, '/out:' + out, fresh=fresh)
        if not reference:
            TRACE.append(dict(test=self.id(), fresh=fresh, flags=flags, route=self.last_log))
        return (self.root / out).read_bytes()

    def sections(self, data):
        pe = struct.unpack_from('<I', data, 60)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        optional = struct.unpack_from('<H', data, pe + 20)[0]
        return [struct.unpack_from('<8sIIIIIIHHI', data, pe + 24 + optional + 40*i)
                for i in range(count)]

    def containing(self, data, rva):
        return next(s for s in self.sections(data) if s[2] <= rva < s[2] + s[1])

    def at(self, data, rva):
        s = self.containing(data, rva)
        return s[4] + rva - s[2]

    def test_delay_state_after_last_writable_contributor_removed(self):
        for arch in ['x86_64', 'i686', 'aarch64']:
            payload = self.cc('payload', '__declspec(dllexport) int answer(void){return 1;}', arch, 'msvc')
            self.tool(LLD, '/dll', '/noentry', '/nodefaultlib', '/safeseh:no', payload,
                      '/out:payload.dll', '/implib:payload.lib')
            entry = self.cc('entry', '''
int replacement(void){return 42;}
#ifdef __i386__
#define CALL __stdcall
#else
#define CALL
#endif
void *CALL __delayLoadHelper2(void *d, void **slot){*slot=(void*)&replacement;return *slot;}
__declspec(dllimport) int answer(void);
int entry(void){return answer();}
''', arch, 'msvc')
            readonly = self.cc('readonly', 'const int ordinary_readonly=7;', arch, 'msvc')
            writable = self.cc('writable', 'int ordinary_writable=8;', arch, 'msvc')
            for extra in [[writable], [], [writable], []]:
                for override in [[], ['/section:.rdata,R']]:
                    flags = ['/opt:noref', '/merge:.data=.rdata', *override]
                    inputs = [entry, readonly, 'payload.lib', *extra]
                    flags += ['/delayload:payload.dll']
                    observations = []
                    for data in [self.link(inputs, flags, reference=True), self.link(inputs, flags),
                                 self.link(inputs, flags, fresh=True)]:
                        permissions = []
                        pe = struct.unpack_from('<I', data, 60)[0]
                        magic = struct.unpack_from('<H', data, pe + 24)[0]
                        dirs = pe + 24 + (112 if magic == 0x20b else 96)
                        desc = struct.unpack_from('<I', data, dirs + 13*8)[0]
                        self.assertNotEqual(desc, 0)
                        handle, iat = struct.unpack_from('<II', data, self.at(data, desc) + 8)
                        for target in [handle, iat]:
                            permissions.append(bool(self.containing(data, target)[-1] & 0x80000000))
                        observations.append(permissions)
                    self.assertEqual(observations[0], observations[1], (arch, extra, override, observations))
                    self.assertEqual(observations[0], observations[2], (arch, extra, override, observations))

    def test_fat_ir_transitive_edits_survive_restart(self):
        arch = 'x86_64'
        main = self.cc('entry', 'int value(void); int entry(void){return value();}', arch)
        native = self.cc('native', 'int value(void){return 41;}', arch)
        for mode in ['full', 'thin']:
            for storage in ['loose', 'regular', 'thin']:
                for value in [42, 43, 44]:
                    (self.root / 'ir.c').write_text('int dependency(void); int value(void){return dependency()+%d;}' % (value % 2))
                    (self.root / 'dep.c').write_text('int dependency(void){return %d;}' % value)
                    for name in ['ir', 'dep']:
                        self.tool('clang', '-target', arch + '-windows-gnu', '-O1',
                                  '-flto=' + mode, '-c', name + '.c', '-o', name + '.bc')
                    self.tool('llvm-objcopy', '--add-section=.llvm.lto=ir.bc',
                              '--set-section-flags', '.llvm.lto=exclude', native, 'fat.o')
                    if storage != 'loose':
                        archive = self.root / 'fat.a'
                        archive.unlink(missing_ok=True)
                        self.tool('llvm-ar', 'rcsT' if storage == 'thin' else 'rcs', archive, 'fat.o')
                    inputs = [main, 'fat.o' if storage == 'loose' else 'fat.a', 'dep.bc']
                    flags = ['/fat-lto-objects', '/debug', '/pdb:out.pdb', '/incremental']
                    self.link(inputs, flags)
                    self.assertIn('pe-lto:', self.last_log)
                    warm = (self.root / 'out.exe').read_bytes()
                    pdb = (self.root / 'out.pdb').read_bytes()
                    self.link(inputs, flags)
                    self.assertIn('null-link:', self.last_log)
                    saved = self.env['BALD_CACHE']
                    self.env['BALD_CACHE'] = '0'
                    self.link(inputs, flags)
                    self.assertEqual(warm, (self.root / 'out.exe').read_bytes(), (mode, storage, value))
                    self.assertEqual(pdb, (self.root / 'out.pdb').read_bytes(), (mode, storage, value))
                    self.env['BALD_CACHE'] = saved

    def test_weak_zero_to_archive_definition_edits(self):
        for arch in ['x86_64', 'i686']:
            main = self.cc('main', '__attribute__((weak)) int chosen(void);'
                           'int entry(void){return chosen ? chosen() : 0;}'
                           'int (*pointer)(void)=chosen;', arch)
            for value in [0, 42, 0, 43]:
                # Same member path, changing between weak zero and a definition.
                member = self.cc('member', (('int chosen(void){return %d;}' % value)
                                 if value else 'int unrelated(void){return 9;}') + ' int activate(void){return 0;}', arch)
                self.tool('llvm-ar', 'rcs', 'member.a', member)
                root = '/include:' + ('_' if arch == 'i686' else '') + 'activate'
                for flags in [['/opt:ref'], ['/opt:noref'], ['/opt:ref', root], ['/opt:noref', root]]:
                    images = [self.link([main, 'member.a'], flags, reference=ref) for ref in [True, False]]
                    fresh = self.link([main, 'member.a'], flags, fresh=True)
                    images.append(fresh)
                    for data in images:
                        section = next(s for s in self.sections(data) if s[0].rstrip(b'\0') == b'.data')
                        pointer = int.from_bytes(data[section[4]:section[4]+(8 if arch == 'x86_64' else 4)], 'little')
                        # Weak demand alone leaves the member lazy. Once a
                        # separate root activates it, its real definition wins.
                        self.assertEqual(pointer != 0, bool(value and root in flags), (arch, value, flags))


if __name__ == '__main__':
    suite = unittest.main(exit=False)
    if path := os.environ.get('BALD_AUDIT_TRACE'):
        Path(path).write_text(json.dumps(TRACE, indent=2) + '\n')
    sys.exit(not suite.result.wasSuccessful())
