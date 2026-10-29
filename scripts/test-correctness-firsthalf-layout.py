#!/usr/bin/env python3
"""Empty writable bounds and inherited synthetic-section LMA regressions."""
from pathlib import Path
import sys
import json
import os
import shutil
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Layout(Audit):
    def tool(self, command, cache=False):
        result = super().tool(command, cache)
        destination = os.environ.get('BALD_FIRSTHALF_LAYOUT_RECEIPTS')
        if destination:
            with open(destination, 'a') as stream:
                stream.write(json.dumps({'test': self.id(), 'command': list(map(str, command)),
                                         'cache': cache, 'status': result.returncode,
                                         'stdout_hex': result.stdout.hex(),
                                         'stderr': result.stderr.decode(errors='replace')}) + '\n')
        return result

    def tearDown(self):
        destination = os.environ.get('BALD_FIRSTHALF_LAYOUT_FIXTURES')
        if destination:
            shutil.copytree(self.root, Path(destination) / self._testMethodName, symlinks=True)
        super().tearDown()

    def linked(self, flavor, obj, flags=(), reference=False):
        result, output = self.link(flavor, [obj], flags, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return output, Elf(output)

    def test_F1314_empty_data_bounds_follow_writable_position(self):
        for body in ['', '.bss\n.zero 64\n', '.section .rodata,"a"\n.quad 1\n',
                     '.bss\n.p2align 12\n.zero 64\n', '.data\n.quad 17\n',
                     '.section .custom,"aw"\n.quad 17\n']:
            obj = self.obj('bounds', '.data\n.bss\n.text\n.globl _start\n_start:ret\n' + body)
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    _, image = self.linked(flavor, obj, ['-u', '_edata', '-u', 'edata',
                                                          '-u', '_end', '-u', 'end', '-u', '__bss_start'], reference)
                    symbols = image.symbols()
                    edata, end, bss = [symbols[n][0] for n in ['_edata', '_end', '__bss_start']]
                    self.assertEqual(edata, symbols['edata'][0])
                    self.assertEqual(end, symbols['end'][0])
                    self.assertGreaterEqual(end, bss, (body, flavor, reference, symbols))
                    for bound in ['_edata', '_end', '__bss_start']:
                        self.assertNotEqual(symbols[bound][4], 0xfff1, (body, flavor, reference, bound))
                    initialized = [h[3] + h[5] for h in image.headers
                                   if h[2] & 3 == 3 and h[1] != 8 and h[5]]
                    if initialized:
                        self.assertEqual(edata, max(initialized))
                    elif reference and flavor == 'ld.lld':
                        self.assertEqual(edata, image.sections['.data'][3])
                    else:
                        self.assertEqual(edata, bss)

    def test_F1314_readonly_insert_preserves_initialized_data_position(self):
        script = self.root / 'readonly-insert.ld'
        bounds = ['_edata', '_end', '__bss_start']
        for side, anchor, address in [('AFTER', '.data', ''), ('BEFORE', '.data1', ''),
                                      ('AFTER', '.data1', ''), ('AFTER', '.bss', '0x2000')]:
            for initialized in ['', '.data\n.quad 17\n', '.section .custom,"aw"\n.quad 17\n']:
                for bss in ['', '.zero 8\n']:
                    script.write_text('SECTIONS { .ins ' + address + ' : { *(.extra) } } INSERT ' + side + ' ' + anchor + ';')
                    obj = self.obj('readonly-insert', '.data\n.section .data1,"aw"\n.bss\n.text\n.globl _start\n_start:ret\n'
                                   + initialized + '.section .extra,"a"\n.byte 19\n.bss\n.p2align 12\n' + bss)
                    flags = [item for bound in bounds for item in ['-u', bound]] + ['-T', script]
                    _, oracle = self.linked('bald', obj, flags, True)
                    _, image = self.linked('bald', obj, flags)
                    for bound in bounds:
                        self.assertEqual(image.symbols()[bound][0], oracle.symbols()[bound][0],
                                         (bound, side, anchor, address, initialized, bss))
                    # Empty virtual BSS must keep end relative even without its own header.
                    self.assertNotEqual(image.symbols()['_end'][4], 0xfff1)
                    self.compare('bald', [obj], flags)
                    self.compare('bald', [obj], flags)
                    self.assertIn('null-link:', self.routes[-1]['stderr'])

    def test_F1314_empty_aligned_bss_exported_end_is_relative(self):
        for bound in ['_edata', 'edata', '__bss_start', '_end', 'end']:
            shared = self.obj('shared-end', ('.text\n.globl shared_end\nshared_end:mov _end@GOTPCREL(%rip),%rax;ret\n').replace('_end@', bound + '@'))
            library = self.root / 'libend.so'
            self.checked(['ld', '-shared', '-soname', 'libend.so', shared, '-o', library])
            for data in ['', '.data\n.quad 17\n']:
                obj = self.obj('pie-end', ('.text\n.globl _start\n_start:call shared_end@PLT\n'
                               'lea _end(%rip),%rdx;cmp %rdx,%rax;mov $3,%edi;mov $42,%ecx;cmove %ecx,%edi;'
                               'mov $60,%eax;syscall\n').replace('lea _end', 'lea ' + bound)
                               + data + '.bss\n.p2align 12\n.section .comment,"MS",@progbits,1\n.asciz "bound-override-control"\n')
                flags = ['-pie', '--export-dynamic', '--dynamic-linker', '/lib64/ld-linux-x86-64.so.2',
                         '-rpath', str(self.root)]
                for flavor in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        result, output = self.link(flavor, [obj, library], flags, reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        image = Elf(output)
                        self.assertNotEqual(image.symbols()[bound][4], 0xfff1, (bound, flavor, reference, data))
                        self.assertEqual(self.tool([output]).returncode, 42, (bound, flavor, reference, data))
                    self.compare(flavor, [obj, library], flags)
                    self.compare(flavor, [obj, library], flags)
                    self.assertIn('null-link:', self.routes[-1]['stderr'])
                script = self.root / 'absolute.ld'
                script.write_text('SECTIONS { ' + bound + ' = ABSOLUTE(0x777); } INSERT AFTER .comment;')
                for flavor in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        _, image = self.linked(flavor, obj, [*flags, '-T', script, library], reference)
                        self.assertEqual((image.symbols()[bound][0], image.symbols()[bound][4]), (0x777, 0xfff1), (bound, flavor, reference, data))

        # An explicit read-only INSERT can leave GNU's data cursor in an R-only
        # page. Record that oracle caveat; Bald's existing writable gap is safe.
        script = self.root / 'clear-insert.ld'
        script.write_text('SECTIONS { .ins : { *(.extra) } } INSERT AFTER .data;')
        clear = self.obj('clear-insert', '.text\n.globl _start\n_start:lea _edata(%rip),%rdi;lea _end(%rip),%rsi;'
                         '1:cmp %rsi,%rdi;jae 2f;movb $0,(%rdi);inc %rdi;jmp 1b;'
                         '2:mov $60,%eax;mov $42,%edi;syscall\n.data\n.section .extra,"a"\n.byte 19\n.bss\n.p2align 12\n')
        for reference in [True, False]:
            output, image = self.linked('bald', clear, ['-T', script], reference)
            self.assertEqual(image.symbols()['_edata'][0], image.sections['.ins'][3] + 1)
            self.assertEqual(image.symbols()['_end'][0], image.symbols()['__bss_start'][0])
            status = self.tool([output]).returncode
            self.assertIn(status, [42, -11] if reference else [42])

    def test_F1314_startup_clear_runs_with_only_bss(self):
        source = self.root / 'clear.c'
        source.write_text('extern char _edata[], _end[]; static char buf[64];\n'
                          'static long sys3(long n,long a,long b,long c){long r;'
                          '__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");return r;}\n'
                          'void _start(void){for(char*p=_edata;p<_end;p++)*p=0;buf[0]=111;'
                          'sys3(1,1,(long)buf,1);sys3(60,42,0,0);}\n')
        obj = source.with_suffix('.o')
        self.checked(['gcc', '-O1', '-fno-pie', '-ffreestanding', '-fno-builtin',
                      '-fno-stack-protector', '-c', source, '-o', obj])
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                output, _ = self.linked(flavor, obj, ['-static'], reference)
                run = self.tool([output])
                self.assertEqual((run.returncode, run.stdout), (42, b'o'), (flavor, reference, run.stderr))
            self.compare(flavor, [obj], ['-static'])
            self.compare(flavor, [obj], ['-static'])
            self.assertIn('null-link:', self.routes[-1]['stderr'])

    def test_F1317_empty_backend_orphan_keeps_running_lma(self):
        script = self.root / 'lma.ld'
        script.write_text('SECTIONS { . = 0x1000; .bbb : AT(0x2000) { *(.bbb) } .ccc : { *(.ccc) } }')
        for power in [0, 2, 3, 6]:
            obj = self.obj('lma', '.section .bbb,"a"\n.byte 2\n.section .ccc,"ax"\n.p2align '
                           + str(power) + '\n.byte 4\n')
            for reference in [True, False]:
                _, image = self.linked('bald', obj, ['-T', script], reference)
                addr = image.sections['.ccc'][3]
                loads = [p for p in image.segments if p[0] == 1 and p[3] <= addr < p[3] + p[6]]
                self.assertEqual(len(loads), 1, loads)
                self.assertEqual(loads[0][4] + addr - loads[0][3], 0x2000 + (1 << power))

    def test_F1317_explicit_empty_table_resets_backwards_lma(self):
        script = self.root / 'lma.ld'
        script.write_text('SECTIONS { .text 0x1000 : AT(0x2000) { *(.text) } '
                          '.rela.dyn : { *(.rela*) } .data : { *(.data) } }')
        obj = self.obj('named', '.text\n.globl _start\n_start:ret\n.section .rodata,"a"\n.long 7\n.data\n.byte 9\n')
        for reference in [True, False]:
            _, image = self.linked('bald', obj, ['-T', script], reference)
            addr = image.sections['.data'][3]
            loads = [p for p in image.segments if p[0] == 1 and p[3] <= addr < p[3] + p[6]]
            self.assertEqual(len(loads), 1, loads)
            self.assertEqual(loads[0][4] + addr - loads[0][3], addr)

    def test_F1317_retained_named_table_edits_match_fresh(self):
        script = self.root / 'retained.ld'
        obj = self.obj('retained', '.text\n.globl _start\n_start:ret\n.section .rodata,"a"\n.long 7\n.data\n.byte 9\n')
        for table in ['', '.rela.dyn : { *(.rela*) }']:
            script.write_text('SECTIONS { .text 0x1000 : AT(0x2000) { *(.text) } '
                              + table + ' .data : { *(.data) } }')
            output, _ = self.compare('bald', [obj], ['-T', script])
            actual = Elf(output)
            result, reference = self.link('bald', [obj], ['-T', script], reference=True, output='reference')
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = Elf(reference)
            def delta(image, section):
                address = image.sections[section][3]
                load = next(p for p in image.segments if p[0] == 1 and p[3] <= address < p[3] + p[6])
                return load[4] - load[3]
            for name in ['.text', '.rodata', '.data']:
                self.assertEqual(delta(actual, name), delta(expected, name))
            self.compare('bald', [obj], ['-T', script])
            self.assertIn('null-link:', self.routes[-1]['stderr'])


if __name__ == '__main__':
    Layout.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
