#!/usr/bin/env python3
"""F1107--F1117 and F1127--F1130: default layout and loader operands."""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


def sx(v, n):
    return v - (1 << n) if v & (1 << (n - 1)) else v


class Output(Audit):
    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        r, p = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(r.returncode, 0, r.stderr.decode(errors='replace'))
        return p

    def test_f1107_gnu_text_groups_and_sorted_variant(self):
        obj = self.obj('groups', '.globl _start\n.text\n_start: ret\n' + ''.join(
            f'.section {section},"ax"\n{name}: ret\n' for section, name in [
                ('.text.sorted.03', 's3'), ('.text.hot.f', 'hot'), ('.text.unlikely.f', 'cold'),
                ('.text.exit.f', 'exitfn'), ('.text.sorted.01', 's1'), ('.text.startup.f', 'startup'),
                ('.text.a_unlikely', 'cold2'), ('.text.z', 'z'), ('.text.hotdog','hotdog'), ('.text.exitish','exitish'), ('.text.startupish','startupish'), ('.text.hot.f_unlikely','hotcold'), ('.text.startup.f_unlikely','startupcold'), ('.text.sorted.01_unlikely','sortedcold')]))
        for flags in [[], ['--sort-section=name'], ['--sort-section=alignment']]:
            orders = []
            for reference in [True, False]:
                p = self.linked('bald', [obj], flags, reference)
                syms = Elf(p).symbols()
                orders.append(sorted(['_start', 's3', 'hot', 'cold', 'exitfn', 's1', 'startup', 'cold2', 'z', 'hotdog', 'exitish', 'startupish', 'hotcold', 'startupcold', 'sortedcold'], key=lambda n: syms[n][0]))
            self.assertEqual(orders[0], orders[1], (flags, orders))

    def test_f1101_f1107_assignments_keep_default_text_groups(self):
        for count in [0, 8200]:
            obj = self.obj('defsym-groups', '.globl _start\n.text\n_start: ret\n' + ''.join(
                f'.section .text.regular{i},"ax"\ng{i}: ret\n' for i in range(count)) +
                '.section .text.hot.fn,"ax"\nhot: ret\n.section .text.unlikely.fn,"ax"\ncold: ret\n')
            for expression in ['.+1', '_start+1', 'ALIGN(16)']:
                flags = ['--defsym=x='+expression]
                orders=[]
                for reference in [True, False]:
                    image = Elf(self.linked('bald', [obj], flags, reference))
                    symbols=image.symbols()
                    orders.append(sorted(['_start','hot','cold'],key=lambda name:symbols[name][0]))
                self.assertEqual(orders[0],orders[1],(count,expression,orders))
            layout=self.root/'layout.ld'
            layout.write_text('SECTIONS { .text 0x1000 : { *(.text*) } }')
            orders=[]
            for reference in [True, False]:
                image=Elf(self.linked('bald',[obj],['-T',layout,'--defsym=x=.+1'],reference))
                symbols=image.symbols();orders.append(sorted(['_start','hot','cold'],key=lambda name:symbols[name][0]))
            self.assertEqual(orders[0],orders[1],(count,'explicit script',orders))

    def test_f1107_parallel_chunks_preserve_group_order(self):
        obj = self.obj('parallel-groups', '.globl _start\n.text\n_start: ret\n' + ''.join(
            f'.section .text.{i},"ax"\ng{i}: ret\n' for i in range(8200)) +
            '.section .text.hot.fn,"ax"\nhot: ret\n.section .text.unlikely.fn,"ax"\ncold: ret\n')
        p = self.linked('bald', [obj]); syms = Elf(p).symbols()
        self.assertLess(syms['cold'][0], syms['hot'][0])
        self.assertLess(syms['hot'][0], syms['_start'][0])
        self.assertLess(syms['_start'][0], syms['g0'][0])
        self.assertLess(syms['g0'][0], syms['g8199'][0])

    def test_f1107_grouped_text_keeps_large_unwind_table_searchable(self):
        (self.root/'ld').symlink_to(self.binary)
        source = self.root/'unwind.cc'
        source.write_text('' + ''.join(
            f'__attribute__((noinline,{"cold" if i%2 else "hot"})) int fn{i}(int x){{if(x)throw x;return {i};}}\n' for i in range(4200)) +
            'int main(){try{return fn4199(7);}catch(int value){return value;}}\n')
        self.checked(['g++', '-O1', '-ffunction-sections', '-fno-inline', '-c', source, '-o', 'unwind.o'])
        self.checked(['g++', '-B'+str(self.root)+'/', '-Wl,--threads=1,--no-fork', self.root/'unwind.o', '-o', 'unwind'])
        output = self.root/'unwind'
        self.assertEqual(self.tool([output]).returncode, 7)
        image = Elf(output); section = image.sections['.eh_frame_hdr']; table = image.section_bytes(section)
        self.assertEqual(table[:4], bytes([1,0x1b,3,0x3b]))
        count = struct.unpack_from('<I', table, 8)[0]
        self.assertGreater(count, 4200)
        keys = [section[3]+struct.unpack_from('<i', table, 12+8*i)[0] for i in range(count)]
        self.assertEqual(keys, sorted(keys))
        self.checked(['g++', '-B'+str(self.root)+'/', '-Wl,--threads=2,--no-fork', self.root/'unwind.o', '-o', 'unwind-parallel'])
        parallel = Elf(self.root/'unwind-parallel')
        for name in ['.eh_frame', '.eh_frame_hdr']:
            self.assertEqual(image.section_bytes(image.sections[name]), parallel.section_bytes(parallel.sections[name]))
        expected = None
        for warm, destination in [(False, 'fresh/unwind'), (True, 'retained-unwind'), (True, 'retained-unwind')]:
            command = ['g++', '-B'+str(self.root)+'/', '-Wl,--threads=1,--no-fork,--incremental', self.root/'unwind.o', '-o', destination]
            result = self.tool(command, cache=warm)
            self.assertEqual(result.returncode, 0, result.stderr)
            retained = self.root/destination
            self.assertEqual(self.tool([retained]).returncode, 7)
            if expected is None: expected = retained.read_bytes()
            self.assertEqual(retained.read_bytes(), expected)

    def test_f1108_default_script_orphan_policy(self):
        obj = self.obj('orphan', '.globl _start\n_start: ret\n.section .orph,"a"\n.byte 1\n.section .nonalloc,""\n.byte 2\n')
        for policy in ['error', 'discard', 'warn']:
            for reference in [True, False]:
                r, p = self.link('bald', [obj], ['--orphan-handling='+policy], reference=reference)
                self.assertEqual(r.returncode == 0, policy != 'error', r.stderr)
                if policy == 'discard': self.assertNotIn('.orph', Elf(p).sections)
                if policy == 'warn': self.assertIn(b'orphan', r.stderr)

    def test_f1109_page_size_policies(self):
        obj = self.obj('pages', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        for flavor in ['bald', 'ld.lld']:
            alignments = []
            for reference in [True, False]:
                p = self.linked(flavor, [obj], ['-z', 'common-page-size=0x10000'], reference)
                image = Elf(p)
                alignments.append([seg[7] for seg in image.segments if seg[0] == 1])
                self.assertTrue(all(value == 0x1000 for value in alignments[-1]),
                                (flavor, reference, alignments[-1]))
                if flavor == 'bald':
                    self.assertEqual(image.sections['.text'][3] % 0x10000, 0)
            self.assertEqual(*alignments)
            if flavor == 'ld.lld':
                q = self.linked(flavor, [obj], output='plain')
                self.assertEqual([(s[2], s[3], s[7]) for s in image.segments], [(s[2], s[3], s[7]) for s in Elf(q).segments])
        r, _ = self.link('bald', [obj], ['-z', 'max-page-size=0x800', '-z', 'common-page-size=0x1000'])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b'common page size', r.stderr)

    def test_f1111_omagic_self_modifying_text(self):
        obj = self.obj('smc', '.globl _start\n_start: movb $7,slot(%rip)\nmovzbl slot(%rip),%edi\nmov $60,%eax\nsyscall\nslot: .byte 0\n')
        for flavor in ['bald', 'ld.lld']:
            p = self.linked(flavor, [obj], ['-N'])
            self.assertTrue(all(s[1] & 2 for s in Elf(p).segments if s[0] == 1 and s[1] & 1))
            self.assertEqual(self.tool([p]).returncode, 7)

    def test_f1112_build_id_raw_outputs(self):
        obj = self.obj('boot', '.code16\n.globl _start\n_start: jmp .\n.org 510\n.word 0xaa55\n', 'i386-linux-gnu')
        for flavor in ['bald', 'ld.lld']:
            for kind in ['binary', 'ihex', 'srec'] if flavor == 'bald' else ['binary']:
                results = []
                for reference in [True, False]:
                    p = self.linked(flavor, [obj], ['-m', 'elf_i386', '--oformat='+kind, '--build-id=0x11223344', '-Ttext=0x7c00'] + (['--image-base=0'] if flavor == 'ld.lld' else []), reference)
                    results.append(p.read_bytes())
                self.assertEqual(results[0], results[1], (flavor, kind, [len(b) for b in results]))

    def test_f1113_lld_ignores_builtin_sorts(self):
        obj = self.obj('sorts', '.globl _start\n_start: ret\n' + ''.join(f'.section .text.{n},"ax"\n.p2align {a}\n{n}: ret\n' for n,a in [('zeta',2),('alpha',4),('mid',3),('beta',5)]) + '.comm c1,1,1\n.comm c8,8,8\n.comm c4,4,4\n')
        for flag in ['--sort-section=name', '--sort-section=alignment', '--sort-common']:
            p = self.linked('ld.lld', [obj], [flag]); a = Elf(p).symbols()
            q = self.linked('ld.lld', [obj], output='plain'); b = Elf(q).symbols()
            self.assertEqual({k:v[0] for k,v in a.items()}, {k:v[0] for k,v in b.items()})

    def test_f1114_suppressed_warnings_stay_suppressed(self):
        obj = self.obj('execstack', '.globl _start\n_start: ret\n.section .note.GNU-stack,"x"\n')
        for warning, extra in [('execstack', []), ('rwx-segments', ['-N'])]:
            for flags in [[f'--no-warn-{warning}', f'--error-{warning}'], [f'--error-{warning}', f'--no-warn-{warning}']]:
                for reference in [True, False]: self.linked('bald', [obj], extra+flags, reference)
            r, _ = self.link('bald', [obj], extra+[f'--warn-{warning}', f'--error-{warning}'])
            self.assertNotEqual(r.returncode, 0)

    def test_f1115_android_packed_relocations_preserve_all_records(self):
        for target, word in [('aarch64-linux-android', '.quad'), ('x86_64-linux-android', '.quad'), ('armv7a-linux-android', '.long')]:
            obj = self.obj('aps-'+target, f'.data\n{word} a,b,a,b\n.globl a,b\na: {word} 0\nb: {word} 0\n', target)
            for reference in [True, False]:
                p = self.linked('ld.lld', [obj], ['-shared', '--pack-dyn-relocs=android'], reference)
                text = self.checked(['llvm-readelf', '-r', p]).decode()
                self.assertNotIn('_NONE', text)
                records = [line for line in text.splitlines() if '_ABS' in line or 'R_X86_64_64' in line]
                self.assertEqual(len(records), 4, text)
                self.assertEqual(sum(' a' in line for line in records), 2, text)

    def test_f1116_dynamic_pc32_preserves_interposition(self):
        obj = self.obj('pc32', '.globl f,getrel\n.type f,@function\nf: mov $5,%eax\nret\ngetrel: lea slot(%rip),%rax\nret\n.data\nslot: .long f-.\n.section .note.GNU-stack,"",@progbits\n')
        c = self.root/'main.c'; c.write_text('extern int *getrel(void); int main(){int*p=getrel();return ((int(*)(void))((char*)p+*p))();}')
        preload = self.root/'preload.c'; preload.write_text('int f(void){return 77;}')
        self.checked(['cc', '-shared', '-fPIC', preload, '-o', 'preload.so'])
        objects = [obj, self.obj('pc32-absolute', (self.root/'pc32.s').read_text() + '.globl absolute\n.set absolute,1\n')]
        for obj in objects:
            for reference in [True, False]:
                library = self.linked('bald', [obj], ['-shared'], reference, 'libpc.so')
                self.assertIn('R_X86_64_PC32', self.checked(['readelf','-rW',library]).decode())
                self.checked(['cc', c, library, '-Wl,-rpath,'+str(self.root), '-o', 'runner'])
                self.assertEqual(self.tool([self.root/'runner']).returncode, 5)
                import subprocess
                r = subprocess.run([str(self.root/'runner')], env=dict(os.environ, LD_PRELOAD=str(self.root/'preload.so')))
                self.assertEqual(r.returncode, 77)
        ro = self.obj('pc32-ro', '.globl f\n.type f,@function\nf: ret\n.section .rodata\n.long f-.\n')
        r, _ = self.link('bald', [ro], ['-shared', '-z', 'text']); self.assertNotEqual(r.returncode, 0)

    def test_f1117_data_only_undefined_weak_is_zero(self):
        for target, word, emulation in [('x86_64-linux-gnu','.quad','elf_x86_64'),('i386-linux-gnu','.long','elf_i386')]:
            obj = self.obj('weak-'+target, f'.globl _start\n_start: ret\n.weak missing\n.data\n{word} missing+8\n.section .note.GNU-stack,"",@progbits\n', target)
            for reference in [True, False]:
                p = self.linked('bald', [obj], ['-m', emulation, '-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2'], reference)
                image = Elf(p)
                self.assertNotIn('missing', image.symbols(True))
                self.assertEqual(int.from_bytes(image.section_bytes(image.sections['.data']), 'little'), 8)
                self.assertNotIn('missing', self.checked(['readelf','-rW',p]).decode())
            code = 'mov missing@GOTPCREL(%rip),%rax' if word == '.quad' else 'mov missing@GOT(%ebx),%eax'
            got = self.obj('weak-got-'+target, f'.globl _start\n_start: {code}\nret\n.weak missing\n.data\n{word} missing+8\n', target)
            for reference in [True, False]:
                p = self.linked('bald', [got], ['-m', emulation, '-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2'], reference)
                self.assertIn('missing', Elf(p).symbols(True))
            explicit = self.linked('bald', [obj], ['-m', emulation, '-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-z', 'dynamic-undefined-weak'])
            self.assertIn('missing', Elf(explicit).symbols(True))

    def test_f1127_loongarch_import_branches_target_plt(self):
        self.branch_case('loongarch64-linux-gnu', 'f: ret', 'bl f\nb f', lambda w: sx(((w&0x3ff)<<16)|((w>>10)&0xffff),26)<<2)

    def test_f1128_riscv_import_branches_target_plt(self):
        def immediate(w): return sx(((w>>31)<<20)|(((w>>12)&255)<<12)|(((w>>20)&1)<<11)|(((w>>21)&1023)<<1),21)
        self.branch_case('riscv64-linux-gnu', 'f: nop', 'jal f\nj f', immediate, gnu_pie=False)

    def test_f1129_sparc_import_branches_target_plt(self):
        self.branch_case('sparc64-linux-gnu', 'f: retl\nnop', 'bne f\nnop\nba %xcc,f\nnop', lambda w: sx(w&((1<<(22 if (w>>22)&7 == 2 else 19))-1),22 if (w>>22)&7 == 2 else 19)<<2, big=True, offsets=(0,8), flavors=('bald',))

    def test_f1130_ppc32_conditional_import_targets_call_stub(self):
        self.branch_case('powerpc-linux-gnu', 'f: blr', 'beq 0,f\nbl f\nnop', lambda w: sx(w&0xfffc,16), big=True, offsets=(0,), section='.glink')

    def test_f1130_far_conditional_import_gets_a_reachable_thunk(self):
        provider = self.obj('far-provider', '.globl f\n.type f,@function\nf: blr\n', 'powerpc-linux-gnu')
        library = self.linked('ld.lld', [provider], ['-shared'], True, 'far.so')
        obj = self.obj('far-branch', '.section .text.pad,"ax"\n.space 0x10000\n.section .text.entry,"ax"\n.globl _start\n_start: beq 0,f\nbl f\nnop\n', 'powerpc-linux-gnu')
        p = self.linked('ld.lld', [obj, library], ['-pie', '--no-relax'])
        image = Elf(p); start = image.symbols()['_start'][0]
        insn = int.from_bytes(image.bytes_at(start, 4), 'big')
        target = start + sx(insn & 0xfffc, 16)
        self.assertNotEqual(target, 0)
        stub = image.bytes_at(target, 32)
        self.assertEqual(stub[24:], bytes.fromhex('7d6903a64e800420'))
        high, low = struct.unpack_from('>II', stub, 16)
        callee = (target + 8 + (sx(high & 0xffff, 16) << 16) + sx(low & 0xffff, 16)) & 0xffffffff
        glink = image.sections['.glink']
        self.assertTrue(glink[3] <= callee < glink[3] + glink[5], hex(callee))

    def branch_case(self, target, definition, branches, immediate, big=False, offsets=(0,4), flavors=('bald','ld.lld'), gnu_pie=True, section='.plt'):
        provider = self.obj('provider-'+target, '.globl f\n.type f,@function\n'+definition+'\n', target)
        library = self.linked('ld.lld', [provider], ['-shared'], True, 'lib-'+target+'.so')
        obj = self.obj('branches-'+target, '.globl _start\n_start: '+branches+'\n', target)
        for flavor in flavors:
            for pie in [False, True]:
                if flavor == 'bald' and pie and not gnu_pie:
                    r,_=self.link(flavor,[obj,library],['-pie','--no-relax']);self.assertNotEqual(r.returncode,0);continue
                p=self.linked(flavor,[obj,library],['-pie' if pie else '-no-pie','--no-relax'])
                image=Elf(p);text=image.sections['.text'];data=image.section_bytes(text)
                bounds=image.sections[section]
                for off in offsets:
                    w=struct.unpack_from(('>' if big else '<')+'I',data,off)[0]
                    address=text[3]+off+immediate(w)
                    self.assertTrue(bounds[3]<=address<bounds[3]+bounds[5],(target,flavor,pie,hex(address),bounds))


if __name__ == '__main__': unittest.main()
