#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["unicorn==2.1.4"]
# ///
"""F69: independent file/RVA/debug/TLS validation through successive growth edits."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_pe_image import Pe
from script_support import load_script

emulator = load_script('pe-emulate.py', 'coordinate_emulator')
Audit.binary = Path(sys.argv.pop(1)).resolve()


class Coordinates(Audit):
    def inspect(self, path, expected, callback):
        pe = Pe(path)
        extents = []
        for virtual, rva, size, raw in pe.sections.values():
            if size:
                self.assertEqual(pe.offset(rva, size), raw)
                if pe.alignment < 4096:
                    self.assertEqual(raw, rva)
                extents.append((raw, raw+size))
        extents.sort()
        self.assertTrue(all(a[1] <= b[0] for a,b in zip(extents, extents[1:])))
        debug, size = pe.directory(6)
        self.assertGreater(size, 0)
        self.assertEqual(size % 28, 0)
        cv = []
        for at in range(debug, debug+size, 28):
            kind, length, rva, pointer = struct.unpack_from('<4I', pe.memory, at+12)
            self.assertEqual(pointer, pe.offset(rva, length))
            self.assertEqual(pe.data[pointer:pointer+length], bytes(pe.memory[rva:rva+length]))
            if kind == 2:
                self.assertEqual(bytes(pe.memory[rva:rva+4]), b'RSDS')
                cv.append(bytes(pe.memory[rva:rva+length]))
        self.assertEqual(len(cv), 1)
        tls, length = pe.directory(9)
        self.assertEqual(length, 40 if pe.bits == 64 else 24)
        start, end, index, callbacks = struct.unpack_from('<4Q' if pe.bits == 64 else '<4I', pe.memory, tls)
        template = bytes(pe.memory[start-pe.base:end-pe.base])
        self.assertEqual(template, bytes([expected])*len(template))
        if callback:
            self.assertNotEqual(pe.integer(callbacks-pe.base), 0)
        for rebased in [False, True]:
            result = emulator.run(path, relocate=rebased)
            self.assertIsNone(result.fault, result)
            self.assertEqual(result.exit_code, 42, result)
        return template

    def test_f69_tls_callback_backing_and_debug_pointers_across_alignment_domains(self):
        for arch in ['x86_64', 'i686', 'aarch64']:
            with self.subTest(arch=arch):
                self.exercise(arch)

    def exercise(self, arch):
        prefix = '_' if arch == 'i686' else ''
        word = '.long' if arch == 'i686' else '.quad'
        code = 'mov w0,#42' if arch == 'aarch64' else 'mov $42,%eax'
        callback_return = 'retl $12' if arch == 'i686' else 'ret'
        fixed = self.obj('fixed', f'.text\n.globl {prefix}entry\n{prefix}entry:{code}\nret\n.data\nindex:.long 0\n{word} {prefix}entry\n'
            '.section .tls$AAA,"dw"\nstart:\n.section .tls$ZZZ,"dw"\nend:\n'
            f'.section .CRT$XLA,"bw"\ncallbacks:.zero {4 if prefix else 8}\n.section .CRT$XLZ,"bw"\n.zero {4 if prefix else 8}\n'
            f'.section .rdata$tls,"dr"\n.p2align 3\n.globl {prefix}_tls_used\n{prefix}_tls_used:{word} start,end,index,callbacks+{4 if prefix else 8}\n.long 0,0\n', arch+'-windows-msvc')
        # CRT backing begins as NOBITS, then acquires relocatable callback pointers.
        # Merging into rdata exercises moving storage that contains debug metadata.
        for align in [16, 512, 4096, 8192]:
            for merge in [False, True]:
                with self.subTest(align=align, merge=merge):
                    flags = ['/entry:entry','/subsystem:console','/safeseh:no','/nodefaultlib','/opt:noref,noicf','/timestamp:0',
                             '/debug:full','/pdb:'+str(self.root/'image.pdb'),'/pdbaltpath:image.pdb',
                             f'/align:{align}',f'/filealign:{min(512,align)}',
                             *(['/merge:.CRT=.rdata'] if merge else [])]
                    for step, count in enumerate([0, 8, 80, 600, 0]):
                        source = f'.section .tls$M,"dw"\n.fill {max(1,count)},1,{step+1}\n'
                        if count:
                            source += f'.text\ncb:{callback_return}\n.section .CRT$XLC,"dr"\n.rept {count}\n{word} cb\n.endr\n'
                            source += '.data\n' + f'{word} cb\n'*count
                        else:
                            source += f'.section .CRT$XLC,"bw"\n.zero {4 if prefix else 8}\n'
                        edit = self.obj('edit', source, arch+'-windows-msvc')
                        result, warm = self.link('lld-link', [fixed,edit], flags, warm=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        fresh_flags = [f if not f.startswith('/pdb:') else '/pdb:'+str(self.root/'fresh'/'image.pdb') for f in flags]
                        result, fresh = self.link('lld-link', [fixed,edit], [*fresh_flags,'/incremental'], output='fresh/out')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(self.inspect(warm, step+1, count > 0), self.inspect(fresh, step+1, count > 0))
                        if step:
                            self.assertTrue(b'patch-link:' in self.routes[-1]['stderr'].encode() or b'declined:' in self.routes[-1]['stderr'].encode(), self.routes[-1]['stderr'])


if __name__ == '__main__':
    unittest.main()
