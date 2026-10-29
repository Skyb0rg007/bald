#!/usr/bin/env python3
"""Open layout contracts F1239/F1240/F1242/F1262/F1268–F1273."""
import os
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')
Audit.binary = Path(sys.argv.pop(1)).resolve()


class Layout(Audit):
    machine = []

    def link(self, flavor, objects, flags=(), **kwargs):
        return super().link(flavor, objects, [*self.machine, *flags], **kwargs)

    def script(self, text, name='layout.ld'):
        path = self.root / name
        path.write_text(text)
        return path

    def good(self, flavor, objects, flags=(), reference=False, output='out'):
        result, path = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path

    def arms(self):
        return [True] if REFERENCE_ONLY else [True, False]

    def replay(self, flavor, objects, flags):
        if not REFERENCE_ONLY:
            self.compare(flavor, objects, flags)
            _, route = self.compare(flavor, objects, flags)
            self.assertIn('null-link:', route)

    def entry(self, bits=64):
        self.machine = ['-m', 'elf_i386'] if bits == 32 else []
        code = ('mov $60,%eax; mov $7,%edi; syscall' if bits == 64
                else 'mov $1,%eax; mov $7,%ebx; int $0x80')
        return self.obj('entry' + str(bits), '.text\n.globl _start,absolute_input\n'
                        '.set absolute_input,7\n_start: ' + code + '\n'
                        '.section .note.GNU-stack,"",@progbits\n',
                        target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')

    def test_f1239_cli_defined_names_precede_scripts_without_reordering_values(self):
        for bits in [32, 64]:
            obj = self.entry(bits)
            for flavor in ['bald', 'ld.lld']:
                for body in [False, True]:
                    for before in [False, True]:
                        for value in ['0', 'absolute_input', '(1 + 6)']:
                            assign = 'chosen = DEFINED(option) ? 3 : 1;'
                            script = self.script('SECTIONS { . = 0x400000; .text : { *(.text) ' +
                                                 (assign if body else '') + ' } ' +
                                                 ('' if body else assign) + ' }')
                            cli = ['--defsym=option=' + value]
                            flags = [*cli, '-T', script] if before else ['-T', script, *cli]
                            expected = None
                            for reference in self.arms():
                                path = self.good(flavor, [obj], flags, reference)
                                actual = Elf(path).symbols()['chosen']
                                if reference:
                                    expected = actual
                                else:
                                    self.assertEqual(actual, expected, (bits, flavor, body, before, value))
                                self.assertEqual(self.tool([path]).returncode, 7)
                            self.replay(flavor, [obj], flags)
            # The unused branch must stay unevaluated even during early checks.
            script = self.script('SECTIONS { . = 0x400000; .text : { '
                                 'chosen = DEFINED(option) ? 3 : 1 / .; *(.text) } }')
            for before in [False, True]:
                cli = ['--defsym=option=0']
                flags = [*cli, '-T', script] if before else ['-T', script, *cli]
                for reference in self.arms():
                    image = self.good('ld.lld', [obj], flags, reference)
                    self.assertEqual(Elf(image).symbols()['chosen'][0], 3)
                self.replay('ld.lld', [obj], flags)
            # A forward script assignment is not a command-line declaration.
            ordinary = self.script('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                   'chosen = DEFINED(option) ? 3 : 1; option = 7; }')
            for reference in self.arms():
                image = self.good('ld.lld', [obj], ['-T', ordinary], reference)
                self.assertEqual(Elf(image).symbols()['chosen'][0], 1)

    def test_f1240_memory_defined_sees_cli_names_in_both_positions(self):
        for bits in [32, 64]:
            obj = self.entry(bits)
            for flavor in ['bald', 'ld.lld']:
                for before in [False, True]:
                    for value in ['0', 'absolute_input', '(1 + 6)']:
                        script = self.script('MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : '
                                             '0x800000, LENGTH = DEFINED(option) ? 0x1000 : 0x2000 } '
                                             'SECTIONS { .text : { chosen = ABSOLUTE(.); *(.text) } >R }')
                        cli = ['--defsym=option=' + value]
                        flags = [*cli, '-T', script] if before else ['-T', script, *cli]
                        for reference in self.arms():
                            path = self.good(flavor, [obj], flags, reference)
                            image = Elf(path)
                            self.assertEqual(image.sections['.text'][3], 0x400000)
                            self.assertEqual(image.symbols()['chosen'][0], 0x400000)
                            self.assertEqual(self.tool([path]).returncode, 7)
                        self.replay(flavor, [obj], flags)
            # A similarly named forward script assignment retains LLD's phase.
            ordinary = self.script('MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : '
                                   '0x800000, LENGTH = 0x1000 } '
                                   'SECTIONS { .text : { *(.text) } >R } option = 7;')
            for reference in self.arms():
                image = self.good('ld.lld', [obj], ['-T', ordinary], reference)
                self.assertEqual(Elf(image).sections['.text'][3], 0x800000)
            # Response-file edits must refresh declaration presence and then
            # reach the real null route with the restored option.
            if not REFERENCE_ONLY:
                response = self.root / 'flags.rsp'
                script = self.script('MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : '
                                     '0x800000, LENGTH = 0x1000 } '
                                     'SECTIONS { .text : { *(.text) } >R }')
                for contents, address in [('--defsym=option=0', 0x400000), ('', 0x800000),
                                          ('--defsym=option=7', 0x400000)]:
                    response.write_text(contents)
                    flags = ['-T', script, '@' + str(response)]
                    image, _ = self.compare('ld.lld', [obj], flags)
                    self.assertEqual(Elf(image).sections['.text'][3], address)
                    self.replay('ld.lld', [obj], flags)


    def lmas(self, image):
        rows = {}
        for line in self.checked(['objdump', '-h', image]).decode().splitlines():
            columns = line.split()
            if len(columns) >= 7 and columns[0].isdigit():
                rows[columns[1]] = (int(columns[3], 16), int(columns[4], 16))
        return rows

    def binary_bytes(self, image, name):
        path = self.root / name
        self.checked(['objcopy', '-O', 'binary', image, path])
        return path.read_bytes()

    def test_f1242_empty_backend_orphans_participate_in_gnu_lma_history(self):
        for bits in [32, 64]:
            code = self.entry(bits)
            data = self.obj('data', '.data\n.byte 7\n.section .tail,"aw"\n.byte 3\n',
                            target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            for flavor in ['bald', 'ld.lld']:
                for memory in [False, True]:
                    for fixed in ['', '0x404000']:
                        prefix = 'MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 }' if memory else ''
                        region = '>ram' if memory else ''
                        script = self.script(prefix + 'SECTIONS { .text 0x400000 : AT(0x500000) '
                                             '{ *(.text) } ' + region + ' .data ' + fixed +
                                             ' : { *(.data) } ' + region +
                                             ' .tail : { *(.tail) } ' + region + ' }')
                        expected = raw = None
                        for reference in self.arms():
                            image = self.good(flavor, [code, data], ['-T', script], reference)
                            facts = self.lmas(image)
                            facts = {name: facts[name] for name in ['.text', '.data', '.tail']}
                            if flavor == 'bald':
                                self.assertEqual(facts['.tail'][0], facts['.tail'][1])
                            if reference:
                                expected = facts
                                raw = self.binary_bytes(image, 'reference.bin')
                            else:
                                self.assertEqual(facts, expected, (bits, flavor, memory, fixed))
                                self.assertEqual(self.binary_bytes(image, 'candidate.bin'), raw)
                            # Adjacent ROM sections can share a virtual page
                            # across LOADs with different permissions. Execute
                            # the separately paged control, as well as checking
                            # every case's physical bytes independently.
                            if fixed:
                                self.assertEqual(self.tool([image]).returncode, 7,
                                                 (bits, flavor, memory, fixed))
                        self.replay(flavor, [code, data], ['-T', script])
            # Read-only/code output order must keep the inherited delta (F1002).
            for power in [2, 3]:
                obj = self.obj('readonly', '.section .bbb,"a"\n.byte 2\n.section .ccc,"ax"\n'
                               '.p2align ' + str(power) + '\n.globl _start\n_start: .byte 4\n',
                               target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
                script = self.script('SECTIONS { . = 0x400000; .bbb : AT(0x500000) { *(.bbb) } '
                                     '.ccc : { *(.ccc) } }')
                for reference in self.arms():
                    image = self.good('bald', [obj], ['-T', script], reference)
                    self.assertEqual(self.lmas(image)['.ccc'][1], 0x500000 + (1 << power))
                self.replay('bald', [obj], ['-T', script])

        # Zero-sized input statements preserve explicit AT/AT> history even
        # when an aligned empty GOT computes a different, unused load address.
        for bits in [32, 64]:
            code = self.entry(bits)
            data = self.obj('empty-input' + str(bits), '.data\n.section .d2,"aw"\n.quad 1\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            for at, load in [('AT(_etext)', ''), ('', 'AT>FLASH')]:
                script = self.script('MEMORY { FLASH (rx) : ORIGIN = 0x400000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x600000, LENGTH = 1M } '
                    'SECTIONS { .text : { *(.text) _etext = .; } >FLASH .data : ' + at +
                    ' { *(.data) } >RAM ' + load + ' .data2 : { *(.d2) } >RAM }')
                expected = None
                for reference in self.arms():
                    image = self.good('bald', [code, data], ['-T', script], reference)
                    actual = self.lmas(image)['.data2']
                    self.assertEqual(actual[1], Elf(image).symbols()['_etext'][0])
                    if reference:
                        expected = actual
                    else:
                        self.assertEqual(actual, expected)
                    self.assertEqual(self.tool([image]).returncode, 7)
                self.replay('bald', [code, data], ['-T', script])
            script = self.script('SECTIONS { .text 0x401000 : { *(.text) } .data 0x403000 : { *(.d2) } '
                '.empty : AT(0x700000) ALIGN(4096) { empty_start = .; } query = LOADADDR(.empty); }')
            for reference in self.arms():
                image = self.good('bald', [code, data], ['-T', script], reference)
                self.assertEqual(Elf(image).symbols()['query'][0], 0x700000)
                self.assertEqual(Elf(image).symbols()['empty_start'][0], 0x404000)
                self.assertEqual(self.tool([image]).returncode, 7)
            self.replay('bald', [code, data], ['-T', script])
            script = self.script('SECTIONS { . = 0x401000; .text : { *(.text) } .data : { *(.d2) } }')
            for reference in self.arms():
                result, image = self.link('bald', [code, data], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn('dot moved backwards', result.stderr.decode())
                self.assertEqual(self.tool([image]).returncode, 7)
            self.replay('bald', [code, data], ['-T', script])

    def test_f1270_lld_inherits_exact_lma_delta_without_realignment(self):
        for bits in [32, 64]:
            code = self.entry(bits)
            for power in [3, 6]:
                data = self.obj('data', '.data\n.byte 1,2,3\n.section .data2,"aw"\n'
                                '.p2align ' + str(power) + '\n.quad 0x11223344\n',
                                target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
                for fixed, padding, explicit_at in [('', '', ''), ('', '. = ALIGN(0x100);', ''),
                                                     ('0x409000', '', ''), ('', '', 'AT(0x600000)')]:
                    script = self.script('SECTIONS { .text 0x400000 : { *(.text) } '
                                         '.data 0x408000 : AT(ADDR(.text) + SIZEOF(.text)) '
                                         '{ *(.data) } ' + padding + ' .data2 ' + fixed + ' : ' +
                                         explicit_at + ' { *(.data2) } l2 = LOADADDR(.data2); }')
                    for flavor in ['bald', 'ld.lld']:
                        expected = None
                        for reference in self.arms():
                            image = self.good(flavor, [code, data], ['-T', script], reference)
                            facts = self.lmas(image)
                            if explicit_at:
                                self.assertEqual(facts['.data2'][1], 0x600000)
                            elif flavor == 'ld.lld':
                                self.assertEqual(facts['.data2'][1] - facts['.data2'][0],
                                                 facts['.data'][1] - facts['.data'][0])
                            actual = (facts['.data'], facts['.data2'], Elf(image).symbols()['l2'][0])
                            if reference:
                                expected = actual
                            else:
                                self.assertEqual(actual, expected)
                            self.assertEqual(self.tool([image]).returncode, 7)
                        self.replay(flavor, [code, data], ['-T', script])


    def overlay_object(self, bits, data_size=1):
        code = self.entry(bits)
        data = self.obj('overlay', '.section .ov1,"ax"\n.space 3,1\n.section .ov2,"ax"\n'
                        '.space 5,2\n.section .ov3,"ax"\n.byte 3\n.data\n.space ' +
                        str(data_size) + ',9\n',
                        target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
        return [code, data]

    def test_f1271_lld_overlay_region_cursor_uses_the_largest_member(self):
        for bits in [32, 64]:
            objects = self.overlay_object(bits)
            for address in ['', '0x600000']:
                for length in [6, 0x1000]:
                    script = self.script('MEMORY { ROM : ORIGIN = 0x400000, LENGTH = 0x1000 '
                                         'RAM : ORIGIN = 0x600000, LENGTH = ' + str(length) + ' } '
                                         'SECTIONS { .text : { *(.text) } >ROM OVERLAY ' + address +
                                         ' : AT(0x500000) { .o1 { *(.ov1) } .o2 { *(.ov2) } '
                                         '.o3 { *(.ov3) } } >RAM .data : { *(.data) } >RAM }')
                    expected = None
                    for reference in self.arms():
                        path = self.good('ld.lld', objects, ['-T', script], reference)
                        image = Elf(path)
                        self.assertEqual(image.sections['.data'][3], 0x600005)
                        facts = {name: (image.sections[name][3], image.sections[name][5])
                                 for name in ['.o1', '.o2', '.o3', '.data']}
                        if reference:
                            expected = facts
                        else:
                            self.assertEqual(facts, expected)
                        self.assertEqual(self.tool([path]).returncode, 7)
                    self.replay('ld.lld', objects, ['-T', script])
                script = self.script('MEMORY { ROM : ORIGIN = 0x400000, LENGTH = 0x1000 '
                                     'RAM : ORIGIN = 0x600000, LENGTH = 4 } SECTIONS { '
                                     '.text : { *(.text) } >ROM OVERLAY ' + address +
                                     ' : { .o1 { *(.ov1) } .o2 { *(.ov2) } .o3 { *(.ov3) } } >RAM }')
                for reference in self.arms():
                    result, _ = self.link('ld.lld', objects, ['-T', script], reference=reference)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('region', result.stderr.decode())

    def test_f1272_gnu_post_overlay_lma_observes_backwards_history(self):
        for bits in [32, 64]:
            for size in [1, 4]:
                objects = self.overlay_object(bits, size)
                for memory in [False, True]:
                    for at in ['', 'AT(0x500000)', 'AT(0x700000)']:
                        prefix = 'MEMORY { RAM : ORIGIN = 0x600000, LENGTH = 0x1000 }' if memory else ''
                        region = '>RAM' if memory else ''
                        script = self.script(prefix + ' SECTIONS { .text 0x400000 : { *(.text) } '
                                             'OVERLAY 0x600000 : ' + at + ' { .o1 { *(.ov1) } '
                                             '.o2 { *(.ov2) } .o3 { *(.ov3) } } ' + region +
                                             ' .data : { *(.data) } ' + region +
                                             ' lx = LOADADDR(.data); }')
                        expected = None
                        for reference in self.arms():
                            result, path = self.link('bald', objects, ['-T', script], reference=reference)
                            # The aligned backend orphan creates the backwards
                            # relation for a one-byte tail on x86-64. ELF32 has
                            # its own four-byte alignment, checked by its oracle.
                            if reference:
                                expected = (result.returncode == 0, self.lmas(path) if not result.returncode else None)
                            else:
                                self.assertEqual(result.returncode == 0, expected[0], result.stderr)
                            if result.returncode:
                                self.assertIn('overlap', result.stderr.decode())
                            else:
                                actual = {name: self.lmas(path)[name] for name in ['.o1', '.o2', '.o3', '.data']}
                                if not reference:
                                    self.assertEqual(actual, {name: expected[1][name] for name in actual})
                                self.assertEqual(Elf(path).symbols()['lx'][0], actual['.data'][1])
                                if bits == 64 and size == 1:
                                    self.assertEqual(actual['.data'][0], actual['.data'][1])
                                    self.assertIn('dot moved backwards', result.stderr.decode())
                                self.assertEqual(self.tool([path]).returncode, 7)
                        if expected[0]:
                            self.replay('bald', objects, ['-T', script])
                        elif not REFERENCE_ONLY:
                            self.compare('bald', objects, ['-T', script], success=False)


    def test_f1262_insert_relro_header_plan_matches_the_emitted_region(self):
        for bits in [32, 64]:
            code = self.entry(bits)
            for name in ['.init_array', '.fini_array', '.data.rel.ro', '.data']:
                obj = self.obj('relro', '.section .text.callback,"ax"\n.globl callback\n'
                               '.type callback,@function\ncallback: ret\n.section ' + name +
                               ',"aw"\n.' + ('quad' if bits == 64 else 'long') + ' callback\n',
                               target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
                for placement in ['AFTER .text', 'BEFORE .got']:
                    script = self.script('SECTIONS { ' + name + ' : { *(' + name + ') } } INSERT ' + placement + ';')
                    for mode in [[], ['-static'], ['-z', 'norelro'], ['-pie'], ['-shared']]:
                        expected = None
                        for reference in self.arms():
                            path = self.good('bald', [code, obj], [*mode, '-T', script], reference)
                            image = elf(path)
                            relro = [p for p in image['programs'] if p[0] == 0x6474e552]
                            section = image['sections'][name][0]
                            loads = [p for p in image['programs'] if p[0] == 1 and
                                     p[3] <= section[3] and section[3] + section[5] <= p[3] + p[6]]
                            self.assertTrue(loads)
                            if placement == 'AFTER .text' and not mode:
                                self.assertFalse(relro)
                                self.assertTrue(any(p[1] & 7 == 7 for p in loads))
                            actual = bool(relro)
                            if reference:
                                expected = actual
                            else:
                                self.assertEqual(actual, expected, (bits, name, placement, mode))
                            if mode in [[], ['-static'], ['-z', 'norelro']]:
                                self.assertEqual(self.tool([path]).returncode, 7)
                        self.replay('bald', [code, obj], [*mode, '-T', script])


    def test_f1268_lld_multiple_load_memberships_keep_shared_file_bytes(self):
        import itertools
        for bits in [32, 64]:
            code = self.entry(bits)
            dataobj = self.obj('multi-load-data' + str(bits), '.data\n.long 0x11223344\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            for declarations in itertools.permutations('ab'):
                for tags in [('a','b'), ('b','a'), ('a','b','a'), ('b','a','b')]:
                    for at in [False, True]:
                        extra = ' '.join(name + ' PT_LOAD ' +
                            ('AT(' + str(0x900000 + (name == 'b') * 0x100000) + ')' if at else '') +
                            ';' for name in declarations)
                        script = self.script('PHDRS { text PT_LOAD FILEHDR PHDRS; ' + extra +
                            ' meta PT_NULL; } SECTIONS { . = 0x400000 + SIZEOF_HEADERS; '
                            '.text : { *(.text) } :text .data 0x401000 : { *(.data) } :' +
                            ' :meta :'.join(tags) + ' }')
                        expected = None
                        for reference in self.arms():
                            path = self.good('ld.lld', [code, dataobj], ['-T', script], reference)
                            image = Elf(path)
                            section = image.sections['.data']
                            loads = [p for p in image.segments if p[0] == 1 and p[3] == section[3]]
                            self.assertEqual(len(loads), 2)
                            self.assertTrue(all(p[1] == 6 for p in loads))
                            self.assertEqual({p[2] for p in loads}, {section[4]})
                            self.assertEqual(image.section_bytes(section), bytes.fromhex('44332211'))
                            for load in loads:
                                self.assertEqual(image.data[load[2]:load[2] + 4], bytes.fromhex('44332211'))
                            self.assertTrue(any(p[0] == 0 and p[3] == section[3] for p in image.segments))
                            actual = [(p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]) for p in image.segments]
                            if reference:
                                expected = actual
                            else:
                                self.assertEqual(actual, expected, (bits, declarations, tags, at))
                            self.assertEqual(self.tool([path]).returncode, 7)
                        self.replay('ld.lld', [code, dataobj], ['-T', script])


        for bits in [32, 64]:
            code = self.entry(bits)
            dataobj = self.obj('repeat-load-data' + str(bits), '.data\n.long 0x11223344\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            script = self.script('PHDRS { a PT_LOAD; b PT_LOAD; } SECTIONS { '
                '.text 0x400000 : AT(0x900000) { *(.text) } :a '
                '.data 0x401000 : AT(0xa00000) { *(.data) } :a :b :a }')
            expected = None
            for reference in self.arms():
                path = self.good('ld.lld', [code, dataobj], ['-T', script], reference)
                image = Elf(path)
                loads = [p for p in image.segments if p[0] == 1]
                self.assertEqual(len(loads), 2)
                self.assertEqual(loads[1][4], 0x901000)
                if reference:
                    expected = loads
                else:
                    self.assertEqual(loads, expected)
                self.assertEqual(self.tool([path]).returncode, 7)
            self.replay('ld.lld', [code, dataobj], ['-T', script])

        # An earlier LOAD spanning outputs owned by different LOADs measures
        # virtual memory extent, even when those outputs have unrelated LMAs.
        for bits in [32, 64]:
            code = self.entry(bits)
            dataobj = self.obj('multi-lma-data' + str(bits), '.data\n.long 0x11223344\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            script = self.script('PHDRS { a PT_LOAD; b PT_LOAD; } SECTIONS { '
                '.text 0x400000 : AT(0x900000) { *(.text) } :a '
                '.data 0x401000 : AT(0xa00000) { *(.data) } :a :b }')
            expected = None
            for reference in self.arms():
                path = self.good('ld.lld', [code, dataobj], ['-T', script], reference)
                image = Elf(path)
                loads = [p for p in image.segments if p[0] == 1]
                self.assertEqual(len(loads), 2)
                self.assertEqual(loads[0][6], 0x1004)
                self.assertEqual(loads[0][5], 0x1004)
                self.assertEqual(image.sections['.data'][4], 8192)
                if reference:
                    expected = loads
                else:
                    self.assertEqual(loads, expected)
                self.assertEqual(self.tool([path]).returncode, 7)
            self.replay('ld.lld', [code, dataobj], ['-T', script])

    def test_f1273_lld_backwards_outputs_keep_script_file_order_and_permissions(self):
        for bits in [32, 64]:
            code = self.entry(bits)
            dataobj = self.obj('backwards-data' + str(bits), '.data\n.long 0x11223344\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            for flavor in ['bald', 'ld.lld']:
                for address in [0x500000, 0x500123]:
                    for phdrs in [False, True]:
                        header = 'PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }' if phdrs else ''
                        script = self.script(header + ' SECTIONS { .text ' + hex(address) +
                            ' : { *(.text) } ' + (':text' if phdrs else '') +
                            ' .data 0x400000 : { *(.data) } ' + (':data' if phdrs else '') + ' }')
                        expected = None
                        for reference in self.arms():
                            path = self.good(flavor, [code, dataobj], ['-T', script], reference)
                            image = Elf(path)
                            text, data = image.sections['.text'], image.sections['.data']
                            self.assertEqual(text[4] < data[4], flavor == 'ld.lld')
                            self.assertEqual(image.section_bytes(data), bytes.fromhex('44332211'))
                            loads = [p for p in image.segments if p[0] == 1]
                            self.assertTrue(any(p[3] <= text[3] and text[3] + text[5] <= p[3] + p[6] and p[1] == 5 for p in loads))
                            self.assertTrue(any(p[3] <= data[3] and data[3] + data[5] <= p[3] + p[6] and p[1] == 6 for p in loads))
                            actual = [(p[1], *p[2:7]) for p in loads]
                            if reference:
                                expected = actual
                            else:
                                self.assertEqual(actual, expected, (bits, flavor, address, phdrs))
                            self.assertEqual(self.tool([path]).returncode, 7)
                        self.replay(flavor, [code, dataobj], ['-T', script])



        # A backwards dot also exposes the independent read-only header LOAD.
        for bits in [32, 64]:
            code = self.entry(bits)
            dataobj = self.obj('backwards-dot-data' + str(bits), '.data\n.long 0x11223344\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            script = self.script('SECTIONS { . = 0x500000; .text : { *(.text) } . = . - 0x100; .data : { *(.data) } }')
            expected = None
            for reference in self.arms():
                path = self.good('ld.lld', [code, dataobj], ['-T', script], reference)
                image = Elf(path)
                headers = [p for p in image.segments if p[0] == 1 and p[2] == 0]
                self.assertEqual(len(headers), 1)
                self.assertEqual(headers[0][1], 4)
                self.assertEqual(image.sections['.data'][4] > image.sections['.text'][4], True)
                actual = [(p[1], *p[2:7]) for p in image.segments if p[0] == 1]
                if reference:
                    expected = actual
                else:
                    self.assertEqual(actual, expected)
                self.assertEqual(self.tool([path]).returncode, 7)
            self.replay('ld.lld', [code, dataobj], ['-T', script])

    def test_f1269_gnu_duplicate_loads_place_payload_by_physical_address(self):
        import itertools
        for bits in [32, 64]:
            code = self.entry(bits)
            dataobj = self.obj('duplicate-data' + str(bits), '.data\n.long 0x11223344\n', target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
            for declarations in itertools.permutations('ab'):
                for tags in itertools.permutations('ab'):
                    for second_at in [False, True]:
                        for expression in ['0x900000', 'physical_base + SIZEOF(.data) - 4']:
                            decl = {'a': 'a PT_LOAD AT(' + expression + ');',
                                    'b': 'b PT_LOAD ' + ('AT(0xa00000)' if second_at else '') + ';'}
                            script = self.script('physical_base = 0x900000; PHDRS { text PT_LOAD FILEHDR PHDRS; ' +
                                ' '.join(decl[n] for n in declarations) +
                                ' } SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text '
                                '.data 0x401000 : { *(.data) } :' + tags[0] + ' :' + tags[1] + ' }')
                            expected = None
                            for reference in self.arms():
                                path = self.good('bald', [code, dataobj], ['-T', script], reference)
                                image = Elf(path)
                                section = image.sections['.data']
                                loads = [p for p in image.segments if p[0] == 1 and p[3] == section[3]]
                                self.assertEqual(len(loads), 2)
                                physical = sorted(loads, key=lambda p: p[4])
                                self.assertLess(physical[0][2], physical[1][2])
                                self.assertEqual(section[4], physical[1][2])
                                self.assertEqual(image.data[physical[0][2]:physical[0][2] + 4], bytes(4))
                                self.assertEqual(image.data[physical[1][2]:physical[1][2] + 4], bytes.fromhex('44332211'))
                                actual = (section[4], [(p[1], *p[2:7]) for p in image.segments if p[0] == 1])
                                if reference:
                                    expected = actual
                                else:
                                    self.assertEqual(actual, expected, (bits, declarations, tags, second_at, expression))
                                self.assertEqual(self.tool([path]).returncode, 7)
                            self.replay('bald', [code, dataobj], ['-T', script])


if __name__ == '__main__':
    unittest.main()
