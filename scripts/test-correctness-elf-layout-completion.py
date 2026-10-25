#!/usr/bin/env python3
"""F53/F60/F62/F63/F73: independent target-byte, list and loader geometry checks."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Layout(Audit):
    def test_f53_init_fini_order_survives_two_partial_links(self):
        start = '.text\n.globl _start\n_start:\n'
        for name, reverse in [('preinit', False), ('init', False), ('fini', True)]:
            start += f'lea __{name}_array_{"end" if reverse else "start"}(%rip),%r12\n'
            start += f'lea __{name}_array_{"start" if reverse else "end"}(%rip),%r13\n'
            start += f'call walk{1 if reverse else 0}\n'
        start += 'mov $60,%eax\nxor %edi,%edi\nsyscall\n'
        for reverse in [False, True]:
            label = f'walk{int(reverse)}'
            start += f'{label}:cmp %r13,%r12\nje {label}_done\n'
            if reverse: start += 'sub $8,%r12\n'
            start += 'mov (%r12),%rax\ntest %rax,%rax\n'
            start += f'je {label}_next\ncmp $-1,%rax\nje {label}_next\ncall *%rax\n{label}_next:\n'
            if not reverse: start += 'add $8,%r12\n'
            start += f'jmp {label}\n{label}_done:ret\n'
        main = self.obj('entry', start)
        objects = []
        specs = [('preinit_array', '', 'P'), ('init_array', '.00001', 'A'),
                 ('ctors', '.65534', 'B'), ('init_array', '.1', 'C'),
                 ('init_array', '.0', 'D'), ('init_array', '.65534', 'E'),
                 ('init_array', '.65535', 'F'), ('init_array', '.65536', 'G'),
                 ('init_array', '.nonnumeric', 'H'), ('fini_array', '.1', 'I'),
                 ('dtors', '.65534', 'J'), ('fini_array', '', 'K')]
        for index, (kind, suffix, letter) in enumerate(specs):
            label = 'log' + letter
            source = f'.text\n.globl {label}\n.type {label},@function\n{label}:mov $1,%eax\nmov $1,%edi\n'
            source += f'lea tag{letter}(%rip),%rsi\nmov $1,%edx\nsyscall\nret\n'
            source += f'.section .rodata\ntag{letter}:.ascii "{letter}"\n'
            source += f'.section .{kind}{suffix},"aw",@{kind if "array" in kind else "progbits"}\n.quad {label}\n'
            objects.append(self.obj('list' + str(index), source))
        for flavor in ['bald', 'ld.lld']:
            for order in [objects, list(reversed(objects))]:
                with self.subTest(flavor=flavor, order=[str(x) for x in order]):
                    expected = None
                    for reference in [True, False]:
                        result, direct = self.link(flavor, [main, *order], ['--gc-sections'], reference=reference,
                                                   output='reference' if reference else 'out')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        logged = self.checked([direct])
                        if expected is None: expected = logged
                        compared = logged
                        if flavor == 'ld.lld' and not reference:
                            # Bald documents GNU legacy-list conversion in both
                            # frontends; pinned LLD collects these old list sections.
                            compared = compared.replace(b'B', b'').replace(b'J', b'')
                        self.assertEqual(compared, expected, (flavor, reference))
                        for section in ['.preinit_array', '.init_array', '.fini_array']:
                            image = Elf(direct)
                            row = image.sections.get(section)
                            if row:
                                self.assertEqual(row[5] % 8, 0)
                                symbols = {value[0]: name for name, value in image.symbols().items() if name.startswith('log')}
                                for at in range(row[4], row[4] + row[5], 8):
                                    self.assertIn(struct.unpack_from('<Q', image.data, at)[0], symbols)
                        previous = order
                        for stage in range(2):
                            result, partial = self.link(flavor, previous, ['-r'], output=f'partial{stage}', reference=reference)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            previous = [partial]
                        result, final = self.link(flavor, [main, *previous], ['--gc-sections'], output='staged', reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(self.checked([final]), logged, (flavor, reference))

    def test_f53_sentinels_archive_and_priority_edit_restoration(self):
        main = self.obj('archive-main', '.text\n.globl _start\n_start:lea __init_array_start(%rip),%r12\n'
            'lea __init_array_end(%rip),%r13\n1:cmp %r13,%r12\nje 2f\ncall *(%r12)\nadd $8,%r12\njmp 1b\n'
            '2:mov $60,%eax\nxor %edi,%edi\nsyscall\n')
        def constructor(letter, section):
            return self.obj('constructor-' + letter, f'.text\n.globl fn{letter}\nfn{letter}:mov $1,%eax\nmov $1,%edi\n'
                f'lea tag{letter}(%rip),%rsi\nmov $1,%edx\nsyscall\nret\n.section .rodata\ntag{letter}:.ascii "{letter}"\n'
                f'.section {section},"aw",@progbits\n.quad fn{letter}\n')
        b = constructor('B', '.ctors.65533')
        archive = self.root / 'constructors.a'
        self.checked(['llvm-ar', 'rcs', archive, b])
        begin = self.obj('crtbegin', '.section .ctors,"aw"\n.quad -1\n.section .dtors,"aw"\n.quad -1\n')
        end = self.obj('crtend', '.section .ctors,"aw"\n.quad 0\n.section .dtors,"aw"\n.quad 0\n')
        for priority in [1, 3, 2, 1]:
            a = constructor('A', f'.init_array.{priority:05}')
            flags = ['-u', 'fnB', '--gc-sections']
            result, ref = self.link('bald', [main, a, archive, begin, end], flags, reference=True, output='reference')
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = self.checked([ref])
            output, _ = self.compare('bald', [main, a, archive, begin, end], flags)
            self.assertEqual(self.checked([output]), expected)
            self.assertEqual(Elf(output).sections['.init_array'][5], 16)
            previous = [a, archive]
            for stage in range(2):
                result, partial = self.link('bald', previous, ['-r', '-u', 'fnB'], output=f'ctor-partial{stage}')
                self.assertEqual(result.returncode, 0, result.stderr)
                previous = [partial]
            result, final = self.link('bald', [main, *previous, begin, end], flags, output='ctor-final')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.checked([final]), expected)

    def test_f60_merge_suffix_wide_record_and_negative_addends(self):
        for prefix in ['abcdef', 'zzcdef', 'abcdef']:
            source = f'.section .rodata.str1.1,"aMS",@progbits,1\n.Lwhole:.asciz "{prefix}"\n.set .Ltail,.Lwhole+3\n'
            source += '.section .rodata.str2.2,"aMS",@progbits,2\n.Lwide:.short 65,66,67,0\n'
            source += '.section .rodata.cst4,"aM",@progbits,4\n.Lrecord:.long 0x13575aa5,0x24681357\n'
            source += '.data\n.globl pointers\npointers:.quad .Ltail-1,.Lwide+2,.rodata.cst4+4\n'
            path = self.root / 'merge.s'
            path.write_text(source)
            obj = self.root / 'merge.o'
            self.checked(['as', '-L', path, '-o', obj])
            other = self.obj('other', '.section .rodata.str1.1,"aMS",@progbits,1\n.p2align 4\n.asciz "def"\n'
                             '.section .rodata.cst8,"aM",@progbits,8\n.quad 0x2468135713575aa5\n')
            expected = [b'cdef\0', b'B\0C\0\0\0', bytes.fromhex('57136824')]
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    inputs = [obj, other]
                    for stage in range(3):
                        partial = stage < 2
                        result, output = self.link(flavor, inputs, ['-r'] if partial else [],
                                                   reference=reference, output=f'merge{stage}')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        inputs = [output]
                    image = Elf(output)
                    table = image.bytes_at(image.symbols()['pointers'][0], 24)
                    for address, payload in zip(struct.unpack('<3Q', table), expected):
                        self.assertEqual(image.bytes_at(address, len(payload)), payload, (flavor, reference, address))
                output, _ = self.compare(flavor, [obj, other])
                image = Elf(output)
                table = image.bytes_at(image.symbols()['pointers'][0], 24)
                for address, payload in zip(struct.unpack('<3Q', table), expected):
                    self.assertEqual(image.bytes_at(address, len(payload)), payload)

    def test_f63_gap_fill_shrink_grow_and_partial_writers(self):
        for flavor in ['bald', 'ld.lld']:
            for nops in [18, 2, 26, 18]:
                obj = self.obj('fill', '.text\n.globl _start\n_start:jmp bar\n'
                    '.section .text.foo,"ax"\n.globl foo\n.type foo,@function\nfoo:call bar\n' +
                    'nop\n' * nops + 'ret\n.size foo,.-foo\n'
                    '.section .text.bar,"ax"\n.p2align 6\n.globl bar\nbar:mov $60,%eax;mov $37,%edi;syscall\n'
                    '.data\n.globl sentinel\nsentinel:.quad 0x13575aa5\n')
                reference, ref = self.link(flavor, [obj], reference=True, output='reference')
                self.assertEqual(reference.returncode, 0, reference.stderr)
                warm, _ = self.compare(flavor, [obj])
                result, output = self.link(flavor, [obj], output='cold')
                self.assertEqual(result.returncode, 0, result.stderr)
                retained = Elf(warm)
                first, size = retained.symbols()['foo'][:2]
                last = retained.symbols()['bar'][0]
                padding = retained.bytes_at(first+size, last-first-size)
                if flavor == 'ld.lld':
                    self.assertEqual(padding, b'\xcc' * len(padding))
                else:
                    disassembly = self.checked(['llvm-objdump', '-d', '--no-show-raw-insn',
                        f'--start-address={first+size}', f'--stop-address={last}', warm]).decode()
                    instructions = [line for line in disassembly.splitlines() if re.match(r'\s*[0-9a-f]+:', line)]
                    self.assertTrue(instructions, disassembly)
                    self.assertTrue(all('nop' in line or 'data16' in line for line in instructions), disassembly)
                for path in [ref, output]:
                    image = Elf(path)
                    symbols = image.symbols()
                    first, size = symbols['foo'][:2]
                    last = symbols['bar'][0]
                    padding = image.bytes_at(first + size, last - first - size)
                    if path == ref: expected = padding
                    else: self.assertEqual(padding, expected)
                    self.assertEqual(image.bytes_at(symbols['sentinel'][0], 4), b'\xa5\x5a\x57\x13')
                    self.assertEqual(self.tool([path]).returncode, 37, str(path))
                for reference in [True, False]:
                    result, partial = self.link(flavor, [obj], ['-r'], reference=reference, output='fill-partial')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result, final = self.link(flavor, [partial], reference=reference, output='fill-final')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    image = Elf(final)
                    first, size = image.symbols()['foo'][:2]
                    last = image.symbols()['bar'][0]
                    padding = image.bytes_at(first+size, last-first-size)
                    if reference: expected_partial = padding
                    else: self.assertEqual(padding, expected_partial)

    def test_f63_explicit_script_fill_wins_during_shrink_and_growth(self):
        script = self.root / 'fill.ld'
        script.write_text('SECTIONS { .text 0x401000 : { *(.text) *(.text.foo) '
                          'fill_begin = .; FILL(0x1234) . += 13; fill_middle = .; . = ALIGN(64); fill_end = .; *(.text.bar) } .data 0x402000 : { *(.data) } }')
        for flavor in ['bald', 'ld.lld']:
            for count in [18, 2, 26, 18]:
                obj = self.obj('explicit-fill', '.text\n.globl _start\n_start:jmp bar\n'
                    '.section .text.foo,"ax"\n.globl foo\n.type foo,@function\nfoo:call bar\n' +
                    'nop\n' * count + 'ret\n.size foo,.-foo\n'
                    '.section .text.bar,"ax"\n.p2align 6\n.globl bar\nbar:mov $60,%eax;mov $37,%edi;syscall\n'
                    '.data\n.quad 0x13575aa5\n')
                result, ref = self.link(flavor, [obj], ['-T', script], reference=True, output='reference')
                self.assertEqual(result.returncode, 0, result.stderr)
                output, _ = self.compare(flavor, [obj], ['-T', script])
                actual = Elf(output)
                symbols = actual.symbols()
                begin, end = symbols['fill_begin'][0], symbols['fill_end'][0]
                self.assertGreaterEqual(end - begin, 13)
                middle = symbols['fill_middle'][0]
                pattern = b'\x12\x34' if flavor == 'bald' else b'\0\0\x12\x34'
                for low, high in [(begin, middle), (middle, end)]:
                    phase = 0 if flavor == 'bald' else (low-begin) % len(pattern)
                    self.assertEqual(actual.bytes_at(low, high-low), bytes(pattern[(phase+i) % len(pattern)] for i in range(high-low)))
                result, cold = self.link(flavor, [obj], ['-T', script], output='fill-cold')
                self.assertEqual(result.returncode, 0, result.stderr)
                actual, expected = Elf(cold), Elf(ref)
                self.assertEqual(actual.section_bytes(actual.sections['.text']), expected.section_bytes(expected.sections['.text']))
                self.assertEqual(self.tool([output]).returncode, 37)

    def test_f62_live_dead_marker_references_and_registry_remove_restore(self):
        a = self.obj('registry-a', '.section registry,"a"\n.globl item_a\nitem_a:.long 37\n')
        b = self.obj('registry-b', '.section registry,"a"\n.globl item_b\nitem_b:.long 5\n')
        for live in [False, True]:
            body = ('lea __start_registry(%rip),%rsi\nlea __stop_registry(%rip),%rdx\nxor %edi,%edi\n'
                    '1:cmp %rdx,%rsi\nje 2f\nadd (%rsi),%edi\nadd $4,%rsi\njmp 1b\n2:\n' if live else 'mov $37,%edi\n')
            main = self.obj('registry-main', '.text\n.globl _start\n_start:' + body + 'mov $60,%eax\nsyscall\n'
                            '.section .text.dead,"ax"\n.quad __start_registry,__stop_registry\n')
            for flavor in ['bald', 'ld.lld']:
                for policy in [[], ['-z', 'start-stop-gc'], ['-z', 'nostart-stop-gc']]:
                    for root in [True, False, True]:
                        flags = ['--gc-sections', *policy, *(['-u', 'item_a'] if root else [])]
                        reference, ref = self.link(flavor, [main, a, b], flags, reference=True, output='reference')
                        output, _ = self.compare(flavor, [main, a, b], flags, success=reference.returncode == 0)
                        if reference.returncode:
                            continue
                        reference_image, actual = Elf(ref), Elf(output)
                        for marker in ['__start_registry', '__stop_registry']:
                            if live:
                                self.assertEqual(marker in actual.symbols(), marker in reference_image.symbols())
                        # Bald can retain unused static marker records after a
                        # dead reference. They must neither root nor export data.
                        for image in [reference_image, actual]:
                            self.assertFalse(any(name.startswith('__start_registry') or name.startswith('__stop_registry')
                                                 for name in image.symbols(dynamic=True)))
                        def registry(image):
                            row = image.sections.get('registry')
                            return image.section_bytes(row) if row else b''
                        self.assertEqual(registry(actual), registry(reference_image))
                        if live:
                            for image in [reference_image, actual]:
                                symbols = image.symbols()
                                begin, end = symbols['__start_registry'][0], symbols['__stop_registry'][0]
                                self.assertLessEqual(begin, end)
                                self.assertEqual((end-begin) % 4, 0)
                                payload = image.bytes_at(begin, end-begin) if end != begin else b''
                                value = sum(struct.unpack('<' + str((end-begin)//4) + 'I', payload))
                                self.assertEqual(self.tool([ref if image is reference_image else output]).returncode, value)
                            self.assertEqual(actual.bytes_at(actual.symbols()['__start_registry'][0],
                                             actual.symbols()['__stop_registry'][0]-actual.symbols()['__start_registry'][0]),
                                             reference_image.section_bytes(reference_image.sections['registry']))
                        else:
                            self.assertEqual(self.tool([output]).returncode, 37)

    def test_f73_page_mapping_preserves_initialized_bytes_and_bss(self):
        main = self.obj('geometry-main', '.text\n.globl _start\n_start:mov first(%rip),%eax\n'
                        'xor last(%rip),%eax\ncmp $0x44,%eax\njne bad\n'
                        'cmpq $0,uninitialized(%rip)\njne bad\nmov $37,%edi\njmp done\n'
                        'bad:mov $99,%edi\ndone:mov $60,%eax\nsyscall\n')
        for flavor in ['bald', 'ld.lld']:
            for extent in [1, 4095, 4096, 4097, 8192, 1]:
                payload = self.obj('geometry-data', '.data\n.globl first,last\nfirst:.long 0x12345678\n' +
                                   f'.space {extent},0xa5\nlast:.long 0x1234563c\n'
                                   '.bss\n.p2align 4\n.globl uninitialized\nuninitialized:.space 8193\n')
                script = self.root / 'geometry.ld'
                script.write_text('MEMORY { rom(rx) : ORIGIN = 0x400000, LENGTH = 64K '
                    'ram(rw) : ORIGIN = 0x500000, LENGTH = 64K } '
                    'SECTIONS { .text : { *(.text) } > rom .data : { *(.data) } > ram AT> rom '
                    '.bss ALIGN(4096) (NOLOAD) : { *(.bss) } > ram AT> rom }')
                flags = ['-T', str(script)]
                reference, ref = self.link(flavor, [main, payload], flags, reference=True, output='reference')
                self.assertEqual(reference.returncode, 0, reference.stderr)
                output, _ = self.compare(flavor, [main, payload], flags)
                for path in [ref, output]:
                    image = elf(path)
                    memory = {}
                    for kind, permissions, offset, va, pa, filesz, memsz, align in image['programs']:
                        if kind != 1: continue
                        self.assertLessEqual(filesz, memsz)
                        self.assertEqual(offset % align, va % align)
                        for page in (range(va & ~4095, (va+filesz+4095)&~4095, 4096) if filesz else []):
                            file_at = (offset & ~4095) + page - (va & ~4095)
                            contents = image['data'][file_at:file_at+4096].ljust(4096, b'\0')
                            memory.update((page+i, value) for i, value in enumerate(contents))
                        if memsz > filesz:
                            memory.update((at, 0) for at in range(va+filesz if filesz else va & ~4095, (va+memsz+4095)&~4095))
                    for row, data in image['sections'].values():
                        if row[2] & 2 and row[5]:
                            expected = bytes(row[5]) if row[1] == 8 else data
                            self.assertEqual(bytes(memory[at] for at in range(row[3], row[3]+row[5])), expected, (flavor, str(path), row, image['programs']))
                    self.assertEqual(self.tool([path]).returncode, 37, str(path))


if __name__ == '__main__':
    unittest.main()
