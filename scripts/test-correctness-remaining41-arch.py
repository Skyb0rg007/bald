#!/usr/bin/env python3
"""Remaining architecture/GC/partial-output findings, with independent ELF oracles."""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_object
from correctness_elf_support import Elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class Architecture(Audit):
    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)

    def link(self, flavor, objects, flags=(), output='out', warm=False, reference=False):
        if reference and flavor in ['ld', 'bald']:
            data = objects[0].read_bytes()
            machine = int.from_bytes(data[18:20], 'little')
            if '--icf=all' in flags:
                return super().link('ld.lld', objects, flags, output, False, True)
            if machine in [40, 243, 258]:
                bits = 64 if data[4] == 2 else 32
                binary = {40:'aarch64-linux-gnu-ld',243:'riscv64-linux-gnu-ld',258:'loongarch64-linux-gnu-ld'}[machine]
                emulation = 'armelf_linux_eabi' if machine == 40 else 'elf64loongarch' if machine == 258 else f'elf{bits}lriscv'
                path = self.root / output
                bfd_flags = [flag for flag in flags if machine != 258 or not flag.startswith('--image-base=')]
                return self.tool([binary, '-m', emulation, *bfd_flags, *objects, '-o', path]), path
        return super().link('bald' if flavor == 'ld' else flavor, objects, flags, output, warm, reference)

    def linked(self, flavor, objects, flags=(), *, reference=False, output='out', warm=False):
        reference = reference or REFERENCE_ONLY
        if REFERENCE_ONLY and objects[0].name == 'tagged.o' and (flavor == 'ld' or getattr(self, 'tagged_relaxable', False)):
            flags = [*flags, '--no-relax']
        result, path = self.link(flavor, objects, flags, reference=reference, output=output, warm=warm and not reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path, result

    def cross(self, emulation, objects, flags=(), output='reference'):
        path = self.root / output
        binary = 'riscv64-linux-gnu-ld' if 'riscv' in emulation else 'aarch64-linux-gnu-ld'
        result = self.tool([binary, '-m', emulation, *flags, *objects, '-o', path])
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path, result

    def retained(self, flavor, objects, flags, edit):
        first, _ = self.linked(flavor, objects, flags, output='retained', warm=True)
        edit()
        changed, _ = self.linked(flavor, objects, flags, output='retained', warm=True)
        fresh, _ = self.linked(flavor, objects, [*flags, '--incremental'], output='fresh/out')
        self.assertEqual(changed.read_bytes(), fresh.read_bytes())
        before = changed.read_bytes()
        again, result = self.linked(flavor, objects, flags, output='retained', warm=True)
        self.assertEqual(again.read_bytes(), before)
        self.assertIn(b'bald: null-link:', result.stderr)
        if objects[0].stem == 'tagged':
            self.assertEqual(self.tool([again]).returncode, 42)
        return first

    def test_f1245_folded_arm_exidx_has_strict_live_intervals(self):
        for thumb in [False, True]:
            mode = '.thumb\n' if thumb else '.arm\n'
            source = ''
            for name in ['_start', 'same', 'other', 'dead']:
                source += f'.section .text.{name},"ax",%progbits\n{mode}.globl {name}\n.type {name},%function\n'
                source += ('.thumb_func\n' if thumb else '') + name + ':\n.fnstart\n.save {r4,lr}\npush {r4,lr}\n'
                source += ('mov r0,#2\n' if name == 'other' else 'mov r0,#1\n') + 'pop {r4,pc}\n.fnend\n'
            obj = self.obj('arm-unwind', source + '.data\n.globl pointers\npointers:.word _start,same,other\n', target='armv7-linux-gnueabihf')
            personality = self.obj('personality', '.text\n.globl __aeabi_unwind_cpp_pr0\n__aeabi_unwind_cpp_pr0:bx lr\n', target='armv7-linux-gnueabihf')
            for merge in ['--merge-exidx-entries', '--no-merge-exidx-entries']:
                for gc in [[], ['--gc-sections', '-u', 'same', '-u', 'other', '-u', 'pointers']]:
                    for flavor in ['ld', 'ld.lld']:
                        with self.subTest(thumb=thumb, merge=merge, gc=gc, flavor=flavor):
                            flags = [merge, '--icf=all', *gc]
                            for reference in [False, True]:
                                ref_flavor = 'ld.lld' if reference else flavor
                                out, _ = self.linked(ref_flavor, [obj, personality], flags, reference=reference)
                                image = Elf(out); header = image.sections['.ARM.exidx']; data = image.section_bytes(header)
                                addresses = []
                                for at in range(0, len(data), 8):
                                    word = struct.unpack_from(image.endian + 'I', data, at)[0]
                                    delta = (word & 0x3fffffff) - (word & 0x40000000)
                                    addresses.append((header[3] + at + delta) & 0xffffffff)
                                self.assertEqual(addresses, sorted(set(addresses)))
                                symbols = image.symbols()
                                pointers = struct.unpack(image.endian + 'III', image.bytes_at(symbols['pointers'][0], 12))
                                self.assertEqual(pointers[0], pointers[1])
                                self.assertEqual(pointers[0], symbols['_start'][0])
                                if gc:
                                    self.assertNotIn('dead', symbols)
        if not REFERENCE_ONLY:
            def edit_arm():
                self.obj('arm-unwind', source.replace('mov r0,#2', 'mov r0,#3') + '.data\n.globl pointers\npointers:.word _start,same,other\n', target='armv7-linux-gnueabihf')
            for flavor in ['ld', 'ld.lld']:
                self.obj('arm-unwind', source + '.data\n.globl pointers\npointers:.word _start,same,other\n', target='armv7-linux-gnueabihf')
                self.retained(flavor, [obj, personality], flags, edit_arm)

    def note_object(self, name='notes', value=42):
        return self.obj(name, f'.text\n.globl _start\n_start:mov $60,%eax;mov ${value},%edi;syscall\n'
            '.section .text.probe,"ax",@progbits\n.globl probe\nprobe:ret\n'
            '.section .stapsdt.base,"aG",@progbits,.stapsdt.base,comdat\n.weak _.stapsdt.base\n_.stapsdt.base:.byte 0\n'
            '.section .note.stapsdt,"",@note\n.balign 4\n.long 8,36,3\n.asciz "stapsdt"\n.balign 4\n'
            '.quad probe,_.stapsdt.base,0\n.asciz "prov"\n.asciz "probe"\n.byte 0\n.balign 4\n')

    def test_f1248_gnu_nonallocated_note_roots_and_stapsdt_pin(self):
        obj = self.note_object()
        for partial in [False, True]:
            flags = ['--gc-sections', '-u', '_start', *(['-r'] if partial else [])]
            for flavor in ['ld', 'ld.lld']:
                for reference in [False, True]:
                    path, _ = self.linked(flavor, [obj], flags, reference=reference)
                    image = Elf(path); symbols = image.symbols()
                    if flavor == 'ld':
                        self.assertIn('.stapsdt.base', image.sections)
                        self.assertNotEqual(symbols['_.stapsdt.base'][4], 0)
                        self.assertNotEqual(symbols['probe'][4], 0)
                        if partial:
                            report = self.checked(['readelf', '-rW', path])
                            self.assertNotIn(b'R_X86_64_NONE', report)
                        else:
                            note = image.section_bytes(image.sections['.note.stapsdt'])
                            pc, base = struct.unpack_from('<QQ', note, 20)
                            self.assertEqual(pc, symbols['probe'][0])
                            self.assertEqual(base, symbols['_.stapsdt.base'][0])
                            self.assertEqual(self.tool([path]).returncode, 42)
                    else:
                        self.assertNotIn('probe', {k: v for k, v in symbols.items() if v[4] != 0})

        # BFD roots input notes before script placement; SHF_EXCLUDE still wins.
        script = self.root / 'discard-note.ld'
        script.write_text('SECTIONS { .text 0x10000 : { *(.text .text.*) } /DISCARD/ : { *(.note.stapsdt) } }')
        for excluded in [False, True]:
            obj = self.note_object()
            flags = ['--gc-sections', '-u', '_start']
            if excluded:
                parsed = Elf(obj); header = parsed.sections['.note.stapsdt']
                index = parsed.headers.index(header)
                data = bytearray(obj.read_bytes())
                struct.pack_into('<Q', data, parsed.shoff + index * parsed.shentsize + 8, header[2] | 0x80000000)
                obj.write_bytes(data)
            else:
                flags += ['-T', script]
            for reference in [False, True]:
                out, _ = self.linked('ld', [obj], flags, reference=reference)
                image = Elf(out)
                self.assertNotIn('.note.stapsdt', image.sections)
                if excluded:
                    self.assertNotIn('probe', image.symbols())
                else:
                    self.assertIn('probe', image.symbols())

        if not REFERENCE_ONLY:
            # GcPre summaries are shared between personalities of the same producer.
            # Revisit both namespaces to exercise a genuinely cached graph, not a miss.
            obj = self.note_object()
            os.utime(obj, (1700000000, 1700000000))
            for flavor in ['ld.lld', 'ld'] * 4:
                changed, _ = self.linked(flavor, [obj], ['--gc-sections'], warm=True)
                fresh, _ = self.linked(flavor, [obj], ['--gc-sections', '--incremental'], output='fresh/out')
                self.assertEqual(changed.read_bytes(), fresh.read_bytes(), flavor)
                self.assertEqual('probe' in Elf(changed).symbols(), flavor == 'ld')
            _, result = self.linked('ld', [obj], ['--gc-sections'], warm=True)
            self.assertIn(b'bald: null-link:', result.stderr)

    def test_f1249_gnu_riscv_ignores_data_only_abi_flags(self):
        for bits in [32, 64]:
            target = f'riscv{bits}-linux-gnu'; emulation = f'elf{bits}lriscv'
            code = self.obj('rvcode', '.globl _start\n_start:li a0,42;li a7,93;ecall\n', target=target, flags=['-march=rv32imafdc' if bits == 32 else '-march=rv64imafdc', '-mabi=ilp32d' if bits == 32 else '-mabi=lp64d'])
            payload = self.root / 'firmware.bin'; payload.write_bytes(b'firmware\0')
            blob, _ = self.cross(emulation, [payload], ['-r', '-b', 'binary'], output='blob.o')
            for partial in [False, True]:
                flags = ['-r'] if partial else []
                for objects in [[code, blob], [blob, code]]:
                    expected, _ = self.cross(emulation, objects, flags)
                    actual, _ = self.linked('ld', objects, flags)
                    self.assertEqual(struct.unpack_from('<I', actual.read_bytes(), 48 if bits == 64 else 36)[0],
                                     struct.unpack_from('<I', expected.read_bytes(), 48 if bits == 64 else 36)[0])
                    self.assertIn('.data', Elf(actual).sections)
                    if not partial:
                        self.assertEqual(self.tool([f'qemu-riscv{bits}-static', actual]).returncode, 42)
            empty_code = self.obj('rv-empty-text', '.data\n.globl data_only\ndata_only:.word 1\n', target=target,
                                  flags=['-march=rv32imac' if bits == 32 else '-march=rv64imac', '-mabi=ilp32' if bits == 32 else '-mabi=lp64'])
            for reference in [False, True]:
                result, _ = self.link('ld', [code, empty_code], ['-r'], reference=reference or REFERENCE_ONLY)
                self.assertNotEqual(result.returncode, 0, 'BFD still checks objects with an empty executable .text')
            for reference in [False, True]:
                result, _ = self.link('ld.lld', [code, blob], ['-r'], reference=reference or REFERENCE_ONLY)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'floating-point', result.stderr)
            # An actual incompatible code contribution must still be rejected.
            mismatch = self.obj('rvsoft', '.globl incompatible\nincompatible:ret\n', target=target, flags=['-march=rv32imac' if bits == 32 else '-march=rv64imac', '-mabi=ilp32' if bits == 32 else '-mabi=lp64'])
            result, _ = self.link('ld', [code, mismatch], ['-r'], reference=REFERENCE_ONLY)
            self.assertNotEqual(result.returncode, 0)
            if not REFERENCE_ONLY:
                def edit_blob():
                    payload.write_bytes(b'changed!\0')
                    self.cross(emulation, [payload], ['-r', '-b', 'binary'], output='blob.o')
                out = self.retained('ld', [code, blob], [], edit_blob)
                self.assertEqual(self.tool([f'qemu-riscv{bits}-static', out]).returncode, 42)

    def test_f1250_partial_comdat_member_outputs_are_unique(self):
        obj = self.obj('group', '.section .text.a,"axG",@progbits,sig,comdat\n.globl a\na:call external;ret\n'
            '.section .text.b,"axG",@progbits,sig,comdat\n.globl b\nb:call external;ret\n'
            '.globl external\n.text\n.globl _start\n_start:ret\n')
        script = self.root / 'groups.ld'; script.write_text('SECTIONS { .text : { *(.text .text.*) } }\n')
        for reference in [False, True]:
            out, _ = self.linked('ld.lld', [obj], ['-r', '-T', script], reference=reference)
            image = Elf(out)
            for header in image.headers:
                if header[1] == 17:
                    words = struct.unpack(image.endian + 'I' * (header[5] // 4), image.section_bytes(header))
                    self.assertGreater(len(words), 1)
                    self.assertEqual(len(words[1:]), len(set(words[1:])))
            self.checked(['ld', '-r', out, '-o', self.root / 'roundtrip.o'])
        if not REFERENCE_ONLY:
            source = (self.root / 'group.s').read_text()
            self.retained('ld.lld', [obj], ['-r', '-T', script], lambda: self.obj('group', source.replace('call external;ret', 'call external;nop;ret')))

    def test_f1274_arm_gnu_protected_copy_and_function_address(self):
        for function in [False, True]:
            source = ('__attribute__((visibility("protected"))) int pf(void){return 5;} int (*lib_pf(void))(void){return pf;}' if function else
                      '__attribute__((visibility("protected"))) int pv[4]={7}; int *lib_pv(void){return pv;}')
            src = self.root / 'provider.c'; src.write_text(source)
            provider = self.root / 'provider.o'
            self.checked(['clang', '--target=armv7-linux-gnueabihf', '-fPIC', '-ffreestanding', '-c', src, '-o', provider])
            library, _ = self.cross('armelf_linux_eabi', [provider], ['-shared', '-soname', 'libprovider.so'], output='libprovider.so')
            name = 'pf' if function else 'pv'
            code = f'.text\n.globl _start\n_start:movw r4,:lower16:{name};movt r4,:upper16:{name};'
            code += ('blx r4;cmp r0,#5;bne bad;bl lib_pf;cmp r0,r4;beq bad;' if function else
                     'mov r0,#9;str r0,[r4];bl lib_pv;ldr r0,[r0];cmp r0,#7;bne bad;ldr r0,[r4];cmp r0,#9;bne bad;')
            code += 'mov r0,#42;b done;bad:mov r0,#43;done:mov r7,#1;svc #0\n'
            obj = self.obj('arm-reference', code, target='armv7-linux-gnueabihf')
            runtime_flags = ['-dynamic-linker', '/lib/ld-linux-armhf.so.3', '-rpath', self.root]
            armroot = Path(os.environ.get('BALD_REMAINING41_ARM_SYSROOT', '/tmp/bald-remaining41-arm-runtime/sysroot/usr/arm-linux-gnueabihf'))
            self.assertTrue((armroot / 'lib/ld-linux-armhf.so.3').exists(), 'install libc6-armhf-cross or set BALD_REMAINING41_ARM_SYSROOT')
            expected, warning = self.cross('armelf_linux_eabi', [obj, library], runtime_flags)
            self.assertEqual(self.tool(['qemu-arm-static', '-L', armroot, expected]).returncode, 42)

            if not function:self.assertIn(b'protected', warning.stderr)
            for flavor in ['ld']:
                out, result = self.linked(flavor, [obj, library], runtime_flags)
                self.assertEqual(self.tool(['qemu-arm-static', '-L', armroot, out]).returncode, 42)
                image = Elf(out); report = self.checked(['readelf', '-rW', out])
                if not function:
                    self.assertIn(b'R_ARM_COPY', report)
                    if flavor == 'ld':self.assertIn(b'copy reloc against protected', result.stderr)
                    self.assertEqual(image.symbols()['pv'][4] != 0, Elf(expected).symbols()['pv'][4] != 0)
                else:
                    self.assertIn('.plt', image.sections)
                    self.assertNotEqual(image.symbols(True)['pf'][0], 0)
            if not REFERENCE_ONLY:
                def edit_arm_reference():
                    self.obj('arm-reference', code.replace('mov r0,#43', 'mov r0,#44'), target='armv7-linux-gnueabihf')
                retained = self.retained('ld', [obj, library], runtime_flags, edit_arm_reference)
                self.assertEqual(self.tool(['qemu-arm-static', '-L', armroot, retained]).returncode, 42)
            reference_result, _ = self.link('ld.lld', [obj, library], runtime_flags, reference=True)
            actual_result, _ = self.link('ld.lld', [obj, library], runtime_flags, reference=REFERENCE_ONLY)
            self.assertEqual(actual_result.returncode == 0, reference_result.returncode == 0)
        # BFD x86-64 keeps its existing protected-copy refusal.
        src = self.root / 'x86-provider.c'; src.write_text('__attribute__((visibility("protected"))) int pv=7;')
        provider = self.root / 'x86-provider.o'; self.checked(['clang', '-fPIC', '-c', src, '-o', provider])
        library, _ = self.linked('ld', [provider], ['-shared'], reference=True, output='libx86.so')
        obj = self.obj('x86-reference', '.globl _start\n_start:mov pv(%rip),%eax;ret\n')
        result, _ = self.link('ld', [obj, library], reference=REFERENCE_ONLY)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'protected', result.stderr)

    def test_f1277_loongarch_weak_branches_check_reach_and_alignment(self):
        for instruction in ['bl w', 'b w', 'beqz $a0,w', 'beq $a0,$a1,w', '.reloc .,R_LARCH_CALL36,w\npcaddu18i $t0,0\njirl $ra,$t0,0']:
            source = self.root / 'weak-la.s'; source.write_text('.weak w\n.globl _start\n_start:\n' + instruction + '\nret\n')
            obj = self.root / 'weak-la.o'
            self.checked(['llvm-mc', '-triple=loongarch64', '-filetype=obj', source, '-o', obj])
            for flavor in ['ld', 'ld.lld']:
                for reference in [False, True]:
                    # BFD resolves an unbound weak branch to its own site;
                    # LLD resolves S=0 and checks the actual displacement.
                    far = '0x3000000010' if 'CALL36' in instruction else '0x30000010'
                    result, far_output = self.link(flavor, [obj], ['-static', '--image-base=0x10000', '-Ttext=' + far], reference=reference or REFERENCE_ONLY)
                    if flavor == 'ld.lld':
                        self.assertNotEqual(result.returncode, 0, (instruction, flavor))
                        self.assertIn(b'range', result.stderr)
                    else:
                        self.assertEqual(result.returncode,0,result.stderr)
                        far_text=elf(far_output)['sections']['.text'][1]
                    out, _ = self.linked(flavor, [obj], ['-static', '--image-base=0x1000', '-Ttext=0x1000'], reference=reference)
                    image = Elf(out)
                    table=image.symbols()
                    if 'w' in table:self.assertEqual(table['w'],(0,0,0,2,0,0))
                    else:self.assertEqual(flavor,'ld')
                    if flavor == 'ld':self.assertEqual(elf(out)['sections']['.text'][1],far_text)
            if not REFERENCE_ONLY:
                def edit_la():
                    source.write_text(source.read_text().replace('ret', 'nop;ret'))
                    self.checked(['llvm-mc', '-triple=loongarch64', '-filetype=obj', source, '-o', obj])
                for flavor in ['ld', 'ld.lld']:
                    self.retained(flavor, [obj], ['-static', '--image-base=0x1000', '-Ttext=0x1000'], edit_la)

        for kind, word, tail in [('B16', 0x58000000, ''), ('B21', 0x40000000, ''), ('B26', 0x54000000, ''), ('CALL36', 0x1e00000c, '\njirl $ra,$t0,0')]:
            source.write_text(f'.weak w\n.globl _start\n_start:\n.reloc .,R_LARCH_{kind},w+1\n.word {word}{tail}\n')
            self.checked(['llvm-mc', '-triple=loongarch64', '-filetype=obj', source, '-o', obj])
            for flavor in ['ld', 'ld.lld']:
                for reference in [False, True]:
<<<<<<< HEAD
                    result, path = self.link(flavor, [obj], ['-static', '--image-base=0x1000', '-Ttext=0x1000'], reference=reference or REFERENCE_ONLY)
                    if flavor == 'ld.lld':
                        self.assertNotEqual(result.returncode, 0)
                        self.assertRegex(result.stderr, b'align')
                    else:
                        self.assertEqual(result.returncode,0,result.stderr)
                        # GNU ignores the weak target/addend; even A=1 keeps
                        # both branch immediates zero and opcode/register bits.
                        self.assertEqual(elf(path)['sections']['.text'][1],struct.pack('<I',word)+
                                         (bytes.fromhex('8101004c') if tail else b''))
=======
                    result, _ = self.link('ld.lld' if reference else flavor, [obj], ['-static', '--image-base=0x1000', '-Ttext=0x1000'], reference=reference or REFERENCE_ONLY)
                    if not (reference or REFERENCE_ONLY) and flavor == 'ld' and kind != 'CALL36':
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertRegex(result.stderr, b'align')
>>>>>>> origin/main

    def tagged(self, tag, relaxable=False, local=False):
        self.tagged_relaxable = relaxable
        source = '.globl _start\n_start:movq g@GOTPCREL(%rip),%rax;movabs $g,%rdx;cmp %rdx,%rax;mov $43,%edi;jne 1f;mov $42,%edi;1:mov $60,%eax;syscall\n'
        source += f'.data\ng.real:.long 1\n'+('' if local else '.globl g\n')+f'.type g,@object\n.set g,g.real+{tag}\n.size g,4\n'
        return self.obj('tagged', source, flags=[] if relaxable else ['-Wa,-mrelax-relocations=no'])

    def test_f1278_far_aliases_keep_slots_and_lld_legacy_loads_stay_indirect(self):
        for relaxable in [False, True]:
            for local in [False, True]:
                obj = self.tagged('0x7600000000000000', relaxable, local)
                for flavor in ['ld', 'ld.lld']:
                    for flags in [[], ['--no-relax']]:
                        out, _ = self.linked(flavor, [obj], flags)
                        image = Elf(out); self.assertIn('.got', image.sections)
                        self.assertEqual(self.tool([out]).returncode, 42, (relaxable, local, flavor, flags))
                        # GNU's documented --no-relax oracle preserves the same value.
                        ref, _ = self.linked(flavor, [obj], ['--no-relax'], reference=True)
                        self.assertEqual(self.tool([ref]).returncode, 42)
        obj = self.tagged('0', False)
        for reference in [False, True]:
            out, _ = self.linked('ld.lld', [obj], ['--emit-relocs'], reference=reference)
            image = Elf(out)
            self.assertEqual(image.section_bytes(image.sections['.text'])[:3], b'\x48\x8b\x05')
            self.assertIn('.got', image.sections)
            self.assertIn(b'R_X86_64_GOTPCREL ', self.checked(['readelf', '-rW', out]))
        # Exercise clang's actual tagged-global instrumentation and alias runtime.
        source = self.root / 'hwasan.c'; source.write_text('int g=42; int main(void){return g;}\n')
        for reference in [False, True]:
            output = self.root / 'hwasan'
            linker = reference_lld('ld.lld') if reference or REFERENCE_ONLY else str(self.root / 'ld.lld')
            flags = [] if reference or REFERENCE_ONLY else ['-Wl,--no-fork,--threads=1']
            self.checked(['clang', '-fsanitize=hwaddress', '-fuse-ld=' + linker, *flags, source, '-o', output])
            self.assertGreater(Elf(output).symbols()['g'][0], 1 << 48)
            # This host lacks the tagged-address ABI; alias instrumentation is executable.
            self.checked(['clang', '-fsanitize=hwaddress', '-fsanitize-hwaddress-experimental-aliasing', '-fuse-ld=' + linker, *flags, source, '-o', output])
            self.assertEqual(self.tool([output]).returncode, 42)
        if not REFERENCE_ONLY:
            def dense_tagged(tag):
                code = '.globl _start\n_start:' + ''.join(f'movq g{i}@GOTPCREL(%rip),%rax;' for i in range(512))
                code += 'movabs $g511,%rdx;cmp %rdx,%rax;mov $43,%edi;jne 1f;mov $42,%edi;1:mov $60,%eax;syscall\n.data\n'
                code += ''.join(f'.globl g{i}\ng{i}:.quad {i}\n' for i in range(511))
                code += f'g511.real:.quad 511\n.globl g511\n.type g511,@object\n.set g511,g511.real+{tag}\n.size g511,8\n'
                return self.obj('dense-tagged', code, flags=['-Wa,-mrelax-relocations=no'])
            for flavor in ['ld', 'ld.lld']:
                obj = dense_tagged('0')
                out = self.retained(flavor, [obj], ['--no-relax'] if flavor == 'ld' else [], lambda: dense_tagged('0x7600000000000000'))
                self.assertEqual(Elf(out).sections['.got'][5], 512 * 8)
                self.assertEqual(self.tool([out]).returncode, 42)
            for flavor in ['ld', 'ld.lld']:
                for relaxable in [False, True]:
                    for local in [False, True]:
                        obj = self.tagged('0', relaxable, local)
                        for tag in ['0x7600000000000000', '0xf500000000000000', '0']:
                            self.retained(flavor, [obj], [], lambda tag=tag: self.tagged(tag, relaxable, local))
            obj = self.note_object()
            self.retained('ld', [obj], ['--gc-sections'], lambda: self.note_object(value=43))
            self.retained('ld.lld', [obj], ['-r'], lambda: self.note_object(value=42))


if __name__ == '__main__':
    unittest.main()
