#!/usr/bin/env python3
"""Reference and runtime matrices for the selected ELF investigations.

Usage: python scripts/test-correctness-elf-families.py BALD [unittest options]
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64

from correctness_elf_support import Elf
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('ld.lld'))
ROOT = Path(__file__).resolve().parent.parent



class Families(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        temporary = tempfile.TemporaryDirectory(prefix='bald-elf-families-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = 0

    def tool(self, args, success=True, cache=False, env=None):
        settings = dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else '0')
        settings.update(env or {})
        r = subprocess.run(list(map(str, args)), cwd=self.root, env=settings,
                           capture_output=True, text=True, timeout=60)
        if cache and os.environ.get('BALD_FAMILY_LOG'):
            with open(os.environ['BALD_FAMILY_LOG'], 'a') as log:
                log.write(' '.join(map(str, args)) + '\n' + r.stderr + '\n')
        if success:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def source(self, name, source, flags=()):
        path = self.root / name
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool(['clang', '-c', *flags, path, '-o', obj])
        return obj

    def link(self, driver, objects, flags=(), output=None, success=True, cache=False):
        self.serial += 1
        output = output or self.root / f'image-{self.serial}'
        command = {'gnu': ['ld'], 'lld': [LLD], 'bald-gnu': [BALD, '--no-fork'],
                   'bald-lld': [BALD, '-flavor', 'gnu', '--no-fork']}[driver]
        result = self.tool([*command, *flags, *objects, '-o', output], success, cache)
        return output, result

    def test_f224_arithmetic_forms_and_retained_dialect_changes(self):
        obj = self.source('entry.s', '.text\n.globl _start\n_start:ret\n')
        expressions = ['(-7)/3', '(-7)%3', '(-7)<3', '(-7)>3', '(-7)>>3', '(-7)<<3',
                       '1<<64', '1<<65', '(-1)>>64', '0 && (1/0)', '1 || (1/0)',
                       '1 ? 5 : (1/0)', '0 ? (1/0) : 7', '(1/0)', '1<<(-1)']
        for expression in expressions:
            for deferred in [False, True]:
                text = expression.replace('(-7)', 'left').replace('3', 'right').replace('/', ' / ').replace('%', ' % ') if deferred else expression
                script = self.root / 'arithmetic.ld'
                script.write_text('SECTIONS { .text 0x400000 : { *(.text) } left = -7; right = 3; value = '
                                  + text + '; }')
                for personality in ['gnu', 'lld']:
                    with self.subTest(expression=expression, deferred=deferred, personality=personality):
                        reference, rr = self.link(personality, [obj], ['-T', script], success=False)
                        candidate, cr = self.link('bald-' + personality, [obj], ['-T', script], success=False)
                        self.assertEqual(cr.returncode == 0, rr.returncode == 0, cr.stderr + rr.stderr)
                        if rr.returncode == 0:
                            self.assertEqual(Elf(candidate).symbols()['value'][0], Elf(reference).symbols()['value'][0])
        script = self.root / 'dialect.ld'
        script.write_text('SECTIONS { .text 0x400000 : { *(.text) } left = -7; value = left / 3; }')
        for personality in ['gnu', 'gnu', 'lld', 'lld', 'gnu', 'lld']:
            output = self.root / 'retained'
            current, _ = self.link('bald-' + personality, [obj], ['-T', script, '--stats'], output, cache=True)
            reference, _ = self.link(personality, [obj], ['-T', script])
            self.assertEqual(Elf(current).symbols()['value'][0], Elf(reference).symbols()['value'][0])

    def test_f224_section_relative_arithmetic_keeps_value_and_identity(self):
        obj = self.source('relative.s', '.text\n.globl _start\n_start:ret\n')
        for expression in ['left / 3', 'ABSOLUTE(left) / 3', 'right - left', 'left < right',
                           'left >> 3', '0 ? left / 0 : right', 'left ? right : (1 / 0)',
                           '5', '-left', '~left', '!left', 'left * 3', 'left % 3',
                           'left + 5', '5 + left', 'left - 5', 'left - right',
                           'left & 255', 'left | 255', 'left ^ 255', 'left + right',
                           'MIN(left, right)', 'MAX(left, right)', 'ALIGN(left, 16)', 'ALIGN(16)' ]:
            script = self.root / 'relative.ld'
            script.write_text('SECTIONS { .text 0x400000 : { *(.text) } .data 0x800000 : { '
                              'left = .; BYTE(1); . = ALIGN(8); right = .; value = ' + expression + '; } }')
            for personality in ['gnu', 'lld']:
                with self.subTest(expression=expression, personality=personality):
                    result = []
                    for driver in [personality, 'bald-' + personality]:
                        path, status = self.link(driver, [obj], ['-T', script], success=False)
                        if status.returncode:
                            result.append((False, None, None))
                        else:
                            elf = Elf(path)
                            value = elf.symbols()['value']
                            section = next((name for name, h in elf.sections.items()
                                            if value[4] < len(elf.headers) and h == elf.headers[value[4]]), 'ABS')
                            result.append((True, value[0], section))
                    self.assertEqual(*result)

    def test_f224_builtin_address_values_and_dynamic_symbol_bases(self):
        loader_probe = '''
import ctypes, json, sys
try:
    library = ctypes.CDLL(sys.argv[1])
except OSError as error:
    result = {'error': str(error)}
else:
    probe = library.f224_probe
    probe.restype = ctypes.c_size_t
    bias = ctypes.cast(probe, ctypes.c_void_p).value - int(sys.argv[2])
    result = {'value': probe(), 'bias': bias}
print(json.dumps(result))
'''
        obj = self.source('builtin.c', 'typedef __UINTPTR_TYPE__ U; '
            'extern char f224_value; U f224_probe(void){return (U)&f224_value;}', ['-fPIC'])
        expressions = ['ORIGIN(RAM)', 'SEGMENT_START("text-segment", 0x70000)',
            'SEGMENT_START("unknown", .)', 'SEGMENT_START("unknown", left)',
            'SEGMENT_START("unknown", ABSOLUTE(.))', 'SEGMENT_START("unknown", 4)',
            'SEGMENT_START("unknown", ADDR(.text))', 'SEGMENT_START("unknown", LOADADDR(.text))',
            'ORIGIN(RAM) + left', 'SEGMENT_START("unknown", left + 5)']
        script = self.root / 'builtins.ld'
        for expression in expressions:
            script.write_text('MEMORY { RAM (rwx) : ORIGIN = 0x1000, LENGTH = 0x1000000 } '
                'SECTIONS { .text 0x400000 : { *(.text) } .data 0x800000 : { '
                'left = .; f224_value = ' + expression + '; BYTE(1); } }')
            for personality in ['gnu', 'lld']:
                expected = None
                expected_runtime = None
                for driver in [personality, 'bald-' + personality, 'bald-' + personality]:
                    with self.subTest(expression=expression, driver=driver):
                        output = self.root / 'builtins-warm' if driver.startswith('bald') else None
                        path, _ = self.link(driver, [obj], ['-shared', '-T', script], output,
                                            cache=driver.startswith('bald'))
                        elf = Elf(path)
                        symbol = elf.symbols()['f224_value']
                        section = next((name for name, h in elf.sections.items()
                            if symbol[4] < len(elf.headers) and h == elf.headers[symbol[4]]), 'ABS')
                        actual = (symbol[0], section)
                        if expected is None: expected = actual
                        self.assertEqual(actual, expected)
                        # dlopen caches filenames, so use a fresh name for each
                        # retained output while validating the actual loader ABI.
                        loaded = self.root / f'loaded-{self.serial}.so'
                        loaded.write_bytes(path.read_bytes())
                        run = self.tool([sys.executable, '-c', loader_probe, loaded,
                            elf.symbols()['f224_probe'][0]], success=False)
                        self.assertEqual(run.returncode, 0,
                            f'DSO probe exited {run.returncode}: {run.stderr}')
                        result = json.loads(run.stdout)
                        if 'error' in result:
                            # glibc declines a zero-valued, non-ABS definition.
                            # Match the reference loader outcome; other loaders
                            # may resolve it, so this is not a blanket skip.
                            self.assertEqual(symbol[0], 0)
                            self.assertNotEqual(section, 'ABS')
                            self.assertIn('undefined symbol: f224_value', result['error'])
                            outcome = 'unresolved-zero-relative'
                        else:
                            self.assertEqual(result['value'], symbol[0] +
                                (0 if section == 'ABS' else result['bias']))
                            outcome = 'resolved'
                        if expected_runtime is None: expected_runtime = outcome
                        self.assertEqual(outcome, expected_runtime)

    def test_f227_generated_header_thresholds_and_explicit_header_mapping(self):
        provider_obj = self.source('provider.s', '.text\n.globl external\nexternal:ret\n')
        provider, _ = self.link('gnu', [provider_obj], ['-shared', '-soname', str(self.root / 'provider.so')], self.root / 'provider.so')
        for tls in [False, True]:
            for note in [False, True]:
                for dynamic in [False, True]:
                    source = '.text\n.globl _start\n_start:' + ('call external@PLT\n' if dynamic else '') + 'ret\n.data\n.quad 7\n'
                    if tls:
                        source += '.section .tdata,"awT",@progbits\n.quad 17\n.section .tbss,"awT",@nobits\n.zero 32\n'
                    if note:
                        source += '.section .note.test,"a",@note\n.p2align 2\n.long 4,4,1\n.asciz "ABC"\n.long 7\n'
                    obj = self.source('headers.s', source)
                    for threshold in [0x100, 0x180, 0x200]:
                        script = self.root / 'headers.ld'
                        script.write_text('SECTIONS { . = 0x400000 + (SIZEOF_HEADERS > ' + str(threshold)
                                          + ' ? 0x2000 : 0x1000); headers = SIZEOF_HEADERS; '
                                          '.text : { *(.text) } .note : { *(.note*) } '
                                          '.tdata : { *(.tdata) } .tbss : { *(.tbss) } .data : { *(.data) } }')
                        for driver in ['gnu', 'lld', 'bald-gnu', 'bald-lld']:
                            with self.subTest(tls=tls, note=note, dynamic=dynamic, threshold=threshold, driver=driver):
                                path, _ = self.link(driver, [obj] + ([provider] if dynamic else []), ['-T', script, '-z', 'relro'])
                                elf = Elf(path)
                                if driver in ('lld', 'bald-lld'):
                                    # LLD reserves a conservative table before final segment removal.
                                    self.assertGreaterEqual(elf.symbols()['headers'][0], 64 + elf.phnum * elf.phentsize)
                                else:
                                    self.assertEqual(elf.symbols()['headers'][0], 64 + elf.phnum * elf.phentsize)
                                self.assertEqual(any(p[0] == 7 for p in elf.segments), tls)
                                self.assertEqual(any(p[0] == 4 for p in elf.segments), note)
                                self.assertEqual(any(p[0] == 2 for p in elf.segments), dynamic)
                                self.assertLessEqual(elf.phoff + elf.phnum * elf.phentsize, len(elf.data))
                                for p in elf.segments:
                                    if p[0] == 1:
                                        self.assertLessEqual(p[5], p[6])
                                        self.assertLessEqual(p[2] + p[5], len(elf.data))
        script = self.root / 'phdr.ld'
        script.write_text('PHDRS { h PT_PHDR PHDRS; t PT_LOAD FILEHDR PHDRS FLAGS(5); d PT_LOAD FLAGS(6); } '
                          'SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :t '
                          '.data : { *(.data) } :d }')
        obj = self.source('phdr.s', '.text\n.globl _start\n_start:ret\n.data\n.quad 7\n')
        for driver in ['gnu', 'lld', 'bald-gnu', 'bald-lld']:
            elf = Elf(self.link(driver, [obj], ['-T', script])[0])
            self.assertEqual(elf.phnum, 3)
            phdr = next(p for p in elf.segments if p[0] == 6)
            self.assertEqual(phdr[5], 3 * elf.phentsize)
            self.assertEqual(phdr[6], phdr[5])

    def test_f219_dynamic_list_forms_match_exports_and_native_interposition(self):
        obj = self.source('dynamic.c', 'int counter=5; int chosen(void){return 7;}\n'
                          'int call(void){return chosen()+counter;}\n', ['-fPIC'])
        override_obj = self.source('override.c', 'int counter=11; int chosen(void){return 13;}\n', ['-fPIC'])
        override, _ = self.link('gnu', [override_obj], ['-shared'])
        main = self.root / 'main.c'
        main.write_text('#include <stdio.h>\nint call(void);int main(void){printf("%d\\n",call());}\n')
        for option, contents in [
            ('--dynamic-list', '{ chosen; };'),
            ('--dynamic-list', '{ cho*; };'),
            ('--dynamic-list', '{ "chosen"; };'),
            ('--dynamic-list', '{ "cho*"; };'),
            ('--dynamic-list', '{ counter; };'),
            ('--dynamic-list', '{ chosen; counter; };'),
            ('--export-dynamic-symbol-list', '{ chosen; };'),
            ('--export-dynamic-symbol', None),
            ('--dynamic-list-data', None),
        ]:
            symbols = self.root / 'dynamic.list'
            if contents:
                symbols.write_text(contents)
            flags = [option + '=' + str(symbols)] if contents else [option + '=chosen'] if option == '--export-dynamic-symbol' else [option]
            for personality in (['gnu'] if option == '--dynamic-list-data' else ['gnu', 'lld']):
                with self.subTest(option=option, contents=contents, personality=personality):
                    outputs = []
                    for driver in [personality, 'bald-' + personality]:
                        image, result = self.link(driver, [obj], ['-shared', '-Bsymbolic', *flags], success=False)
                        if result.returncode:
                            outputs.append((False, None, None))
                            continue
                        user_symbols = {n: s[2:4] for n, s in Elf(image).symbols(True).items()
                                        if n in {'counter', 'chosen', 'call'}}
                        exe = self.root / 'program'
                        self.tool(['clang', main, image, '-o', exe])
                        runtime = self.tool([exe], env={'LD_PRELOAD': str(override)}).stdout
                        outputs.append((True, user_symbols, runtime))
                    self.assertEqual(outputs[0], outputs[1])

    def test_f219_generated_cpp_lists_preserve_pointer_and_call_binding(self):
        obj = self.source('cpp.s', '.text\n.globl _Znwm,exported_call\n.type _Znwm,@function\n'
                          '_Znwm:mov $17,%eax;ret\n.type exported_call,@function\n'
                          'exported_call:call _Znwm;ret\n.data\n.globl _ZTI1A,ptr\n'
                          '.type _ZTI1A,@object\n.size _ZTI1A,8\n_ZTI1A:.quad 31\nptr:.quad _ZTI1A\n')
        override_obj = self.source('override-cpp.s', '.text\n.globl _Znwm\n.type _Znwm,@function\n'
                                  '_Znwm:mov $29,%eax;ret\n.data\n.globl _ZTI1A\n'
                                  '.type _ZTI1A,@object\n.size _ZTI1A,8\n_ZTI1A:.quad 43\n')
        override, _ = self.link('gnu', [override_obj], ['-shared'])
        main = self.root / 'cpp-main.c'
        main.write_text('#include <stdio.h>\nlong exported_call(void);extern long *ptr;\n'
                        'int main(void){printf("%ld %ld\\n",exported_call(),*ptr);}\n')
        for flags in [[], ['--dynamic-list-cpp-new'], ['--dynamic-list-cpp-typeinfo'],
                      ['--dynamic-list-cpp-new', '--dynamic-list-cpp-typeinfo']]:
            for personality in (['gnu'] if flags else ['gnu', 'lld']):
                with self.subTest(flags=flags, personality=personality):
                    values = []
                    for driver in [personality, 'bald-' + personality]:
                        image, _ = self.link(driver, [obj], ['-shared', '-Bsymbolic', *flags])
                        exe = self.root / 'cpp-program'
                        self.tool(['clang', main, image, '-o', exe])
                        values.append(self.tool([exe], env={'LD_PRELOAD': str(override)}).stdout)
                    self.assertEqual(*values)

    def test_f228_raw_binary_address_and_zero_fill_matrix(self):
        obj = self.source('raw.s', '.text\n.globl _start\n_start:.byte 0xa1\n'
                          '.data\n.long 0x7e675849\n.bss\n.space 7\n'
                          '.section .after,"a"\n.byte 0xe5\n')
        scripts = [
            '. = 0x1000; .bss : { *(.bss) } .text : { *(.text) } .data : { *(.data) }',
            '. = 0x1000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) }',
            '. = 0x1000; .text : { *(.text) *(.bss) } .data : { *(.data) }',
            '. = 0x1000; .text : { *(.text) } .data (NOLOAD) : { *(.data) } .after : { *(.after) }',
            '.text 0x4000 : AT(0x100) { *(.text) } .data 0x8000 : AT(0x108) { *(.data) }',
            '.text 0x4000 : AT(0x100) { *(.text) } .bss : { *(.bss) } .data 0x8000 : AT(0x110) { *(.data) }',
            'OVERLAY 0x4000 : AT(0x100) { .text { *(.text) } .data { *(.data) } }',
            '. = 0x1000; .text : { LONG(SIZEOF_HEADERS); *(.text) }',
        ]
        for body in scripts:
            script = self.root / 'raw.ld'
            script.write_text('SECTIONS { ' + body + ' after = .; .after : { *(.after) } }')
            with self.subTest(script=body):
                reference, _ = self.link('gnu', [obj], ['-T', script, '--oformat=binary'])
                candidate, _ = self.link('bald-gnu', [obj], ['-T', script, '--oformat=binary'])
                self.assertEqual(candidate.read_bytes(), reference.read_bytes())
                ref_elf, _ = self.link('gnu', [obj], ['-N', '-T', script])
                our_elf, _ = self.link('bald-gnu', [obj], ['-N', '-T', script])
                self.assertEqual(Elf(our_elf).symbols()['after'][0], Elf(ref_elf).symbols()['after'][0])
        script = self.root / 'regions.ld'
        script.write_text('MEMORY { ROM (rx) : ORIGIN = 0x1000, LENGTH = 0x1000\n'
                          ' RAM (rw) : ORIGIN = 0x4000, LENGTH = 0x1000 }\n'
                          'SECTIONS { .text : { *(.text) } > ROM\n'
                          ' .data : { *(.data) } > RAM AT> ROM\n'
                          ' .bss (NOLOAD) : { *(.bss) } > RAM\n'
                          ' .after : { *(.after) } > RAM AT> ROM }')
        reference, _ = self.link('gnu', [obj], ['-T', script, '--oformat=binary'])
        candidate, _ = self.link('bald-gnu', [obj], ['-T', script, '--oformat=binary'])
        self.assertEqual(candidate.read_bytes(), reference.read_bytes())
        output = self.root / 'retained.raw'
        for byte in [17, 17, 29]:
            script.write_text('SECTIONS { .text 0x4000 : AT(0x100) { LONG(SIZEOF_HEADERS); '
                              'BYTE(' + str(byte) + '); *(.text) } .data 0x8000 : AT(0x110) { *(.data) } }')
            warm, _ = self.link('bald-gnu', [obj], ['-T', script, '--oformat=binary', '--stats'], output, cache=True)
            fresh, _ = self.link('bald-gnu', [obj], ['-T', script, '--oformat=binary'])
            reference, _ = self.link('gnu', [obj], ['-T', script, '--oformat=binary'])
            self.assertEqual(warm.read_bytes(), fresh.read_bytes())
            self.assertEqual(warm.read_bytes(), reference.read_bytes())

    def test_f230_f231_moved_static_got_slots_and_addends_execute(self):
        import struct
        targets = ['x86_64', 'aarch64', 'riscv64']
        for arch in targets:
            for value in [42, 57]:
                if arch == 'x86_64':
                    body = ('mov target@GOTPCREL(%rip),%rax; mov (%rax),%edi; mov $60,%eax; syscall\n'
                            '.data\n.globl offset,negative\noffset:.long target@GOTPCREL+8\nnegative:.long target@GOTPCREL-8\n')
                elif arch == 'aarch64':
                    body = ('adrp x1,:got:target; ldr x1,[x1,:got_lo12:target]; ldr x0,[x1]; '
                            'ldr x2,:got:target; cmp x1,x2; b.ne fail; '
                            'adrp x3,offset; add x3,x3,:lo12:offset; ldrsw x2,[x3]; add x2,x2,x3; sub x2,x2,#8; '
                            'ldr x2,[x2]; cmp x1,x2; b.ne fail; mov x8,#93; svc #0\n'
                            'fail:mov x0,#99; mov x8,#93; svc #0\n'
                            '.data\n.globl offset,negative\noffset:.word 0\n.reloc offset,R_AARCH64_GOTPCREL32,target+8\n'
                            'negative:.word 0\n.reloc negative,R_AARCH64_GOTPCREL32,target-8\n')
                else:
                    body = ('.option norelax\n1:auipc a0,%got_pcrel_hi(target); '
                            'ld a0,%pcrel_lo(1b)(a0); ld a0,0(a0); li a7,93; ecall\n')
                obj = self.source('got-' + arch + '.s', '.text\n.globl _start\n_start:\n' + body
                                  + '.data\n.globl target\n.p2align 3\ntarget:.quad '+str(value)+'\n',
                                  ['--target=' + arch + '-linux-gnu'])
                scripts = [[], ['--section-start=.text=0x500000', '--section-start=.data=0x700000',
                                '--section-start=.got=0x580000']]
                script = self.root / 'got.ld'
                script.write_text('MEMORY { code (rx) : ORIGIN = 0x400000, LENGTH = 0x10000\n'
                                  'ram (rw) : ORIGIN = 0x480000, LENGTH = 0x10000 }\n'
                                  'SECTIONS { .text : { *(.text) } >code\n'
                                  '.got : { *(.got) } >ram\n.data : { *(.data) } >ram }')
                scripts.append(['-T', script])
                for flags in scripts:
                    for driver in ['lld', 'bald-lld']:
                        with self.subTest(arch=arch, value=value, flags=flags, driver=driver):
                            image, _ = self.link(driver, [obj], ['--no-relax', *flags])
                            elf = Elf(image)
                            got = elf.sections['.got']
                            slots = elf.data[got[4]:got[4]+got[5]]
                            reserved = 8 if arch == 'riscv64' or (arch == 'aarch64' and driver == 'bald-lld') else 0
                            self.assertEqual(slots, bytes(reserved) + struct.pack('<Q', elf.symbols()['target'][0]))
                            runner = [] if arch == 'x86_64' else ['qemu-' + arch + '-static']
                            self.assertEqual(self.tool([*runner, image], success=False).returncode, value)
                            if arch in ['aarch64', 'x86_64']:
                                for name, addend in [('offset', 8), ('negative', -8)]:
                                    offset = elf.symbols()[name][0]
                                    delta = struct.unpack('<i', elf.bytes_at(offset, 4))[0]
                                    self.assertEqual(offset + delta, got[3] + reserved + addend)
                # Exercise actual retained identity and then provider-byte edits.
                for _ in range(2):
                    warm, _ = self.link('bald-lld', [obj], ['--incremental', '--stats', '--no-relax'],
                                        self.root/('warm-'+arch), cache=True)
                    elf = Elf(warm)
                    got = elf.sections['.got']
                    reserved = 8 if arch in ['aarch64', 'riscv64'] else 0
                    slots = elf.section_bytes(got)
                    self.assertEqual(slots[reserved:reserved+8], struct.pack('<Q', elf.symbols()['target'][0]))
                    # Incremental links reserve zero-filled RELRO patch room
                    # after the live slots (bald-layout-unloaded::protected_room).
                    self.assertEqual(slots[reserved+8:], bytes(len(slots)-reserved-8))
                    relro = [p for p in elf.segments if p[0] == 0x6474e552]
                    if relro:  # Freestanding static outputs have no loader.
                        self.assertTrue(any(p[3] <= got[3] and got[3] + got[5] <= p[3] + p[6] for p in relro),
                                        'incremental GOT slots and patch room remain in RELRO')
                    runner = [] if arch == 'x86_64' else ['qemu-'+arch+'-static']
                    self.assertEqual(self.tool([*runner, warm], success=False).returncode, value)

    def test_f231_absolute_local_tls_and_preemptible_address_slots(self):
        import struct
        for declaration in ['.globl target\n.data\ntarget:.quad 42\n',
                            '.local target\n.data\ntarget:.quad 42\n',
                            '.globl target\n.set target,0x12345678\n',
                            '.globl target\n.section .tdata,"awT",@progbits\n.type target,@tls_object\ntarget:.quad 42\n']:
            obj = self.source('got-forms.s', '.text\n.globl get\nget:.inst 0x90000000\n.reloc get,R_AARCH64_ADR_GOT_PAGE,target\n'
                              '.inst 0xf9400000\n.reloc get+4,R_AARCH64_LD64_GOT_LO12_NC,target\nret\n'
                              '.data\n.globl positive,negative\npositive:.word 0\n'
                              '.reloc positive,R_AARCH64_GOTPCREL32,target+8\nnegative:.word 0\n'
                              '.reloc negative,R_AARCH64_GOTPCREL32,target-8\n'+('' if '.set target' in declaration else declaration),
                              ['--target=aarch64-linux-gnu'])
            definitions = [self.source('absolute.s', declaration, ['--target=aarch64-linux-gnu'])] if '.set target' in declaration else []
            # An explicit .reloc can fold a local label to its section plus
            # input offset. GOT(S)+A then addresses the section's GOT slot plus
            # that offset, not a separate slot containing the label's address.
            source = Elf(obj)
            relocations = source.sections['.rela.data']
            _, info, positive_addend = struct.unpack_from('<QQq', source.data, relocations[4])
            symbols = source.headers[relocations[6]]
            symbol = struct.unpack_from('<IBBHQQ', source.data,
                                        symbols[4] + (info >> 32) * symbols[9])
            section_offset = source.symbols()['target'][0] if symbol[1] & 15 == 3 else 0
            if symbol[1] & 15 == 3:
                self.assertEqual(symbol[3], source.symbols()['target'][4])
                self.assertEqual(symbol[4], 0)
            self.assertEqual(positive_addend, section_offset + 8)
            _, negative_info, negative_addend = struct.unpack_from(
                '<QQq', source.data, relocations[4] + relocations[9])
            self.assertEqual(negative_info, info)
            self.assertEqual(negative_addend, section_offset - 8)
            for flags in [[], ['-shared'], ['-shared', '-Bsymbolic']]:
                with self.subTest(declaration=declaration, flags=flags):
                    outcomes = []
                    for driver in ['lld', 'bald-lld']:
                        image, status = self.link(driver, [obj, *definitions], ['--no-relax', *flags], success=False)
                        if status.returncode:
                            outcomes.append((False, None))
                            continue
                        elf = Elf(image)
                        got = elf.sections['.got']
                        reserved = 8 if driver == 'bald-lld' else 0
                        values = elf.section_bytes(got)[reserved:]
                        self.assertEqual(len(values), 8)
                        slot = got[3]+reserved
                        for name, addend in [('positive', 8), ('negative', -8)]:
                            place = elf.symbols()[name][0]
                            delta = struct.unpack('<i', elf.bytes_at(place, 4))[0]
                            self.assertEqual(place+delta, slot+section_offset+addend)
                        address = struct.unpack('<Q', values)[0]
                        if address:
                            # Normalize layout-dependent addresses while preserving
                            # absolute symbol and TLS-block coordinate identities.
                            symbol = elf.symbols()['target']
                            expected = symbol[0] - section_offset
                            if symbol[2] == 6:
                                expected += next(p[3] for p in elf.segments if p[0] == 7)
                            self.assertEqual(address, expected)
                        reloc = self.tool(['llvm-readelf', '-rW', image]).stdout
                        kinds = [line.split()[2] for line in reloc.splitlines() if ' R_AARCH64_' in line]
                        outcomes.append((True, kinds))
                    self.assertEqual(*outcomes)

    def test_f231_named_local_got_load_executes(self):
        import struct
        for value in [42, 57]:
            obj = self.source('local-got.s', '.text\n.globl _start\n'
                '_start:adrp x1,:got:target; ldr x1,[x1,:got_lo12:target]; '
                'ldr x0,[x1]; mov x8,#93; svc #0\n'
                '.data\n.quad 0\n.local target\ntarget:.quad '+str(value)+'\n',
                ['--target=aarch64-linux-gnu'])
            self.assertEqual(Elf(obj).symbols()['target'][:4], (8, 0, 0, 0))
            # Instruction fixups keep the named local, unlike explicit .reloc.
            relocations = self.tool(['llvm-readelf', '-rW', obj]).stdout
            self.assertEqual(relocations.count(' target + 0'), 2)
            for flags in [[], ['--section-start=.text=0x500000',
                               '--section-start=.data=0x700000',
                               '--section-start=.got=0x580000']]:
                for driver in ['lld', 'bald-lld']:
                    with self.subTest(value=value, flags=flags, driver=driver):
                        image, _ = self.link(driver, [obj], ['--no-relax', *flags])
                        elf = Elf(image)
                        reserved = 8 if driver == 'bald-lld' else 0
                        self.assertEqual(elf.section_bytes(elf.sections['.got']),
                            bytes(reserved) + struct.pack('<Q', elf.symbols()['target'][0]))
                        self.assertEqual(self.tool(['qemu-aarch64-static', image],
                                                   success=False).returncode, value)

    def test_f232_current_providers_and_archive_selection_trace(self):
        import re
        entry = self.source('trace-entry.s', '.text\n.globl _start\n_start:call provider\nret\n')
        provider = self.source('trace-provider.s', '.text\n.globl provider,alias\nprovider:ret\n.set alias,provider\n')
        unused = self.source('trace-unused.s', '.text\n.globl unused\nunused:ret\n')
        weak = self.source('trace-weak.s', '.text\n.weak provider\nprovider:ret\n')
        weak_entry = self.source('trace-weak-entry.s', '.text\n.globl _start\n.weak provider\n'
                                 '_start:lea provider(%rip),%rax\nret\n')
        archive = self.root / 'trace.a'
        self.tool(['llvm-ar', 'rcs', archive, provider, unused])
        dso = self.link('gnu', [provider], ['-shared', '-soname', 'provider.so'])[0]
        def lines(result):
            text = (result.stderr + result.stdout).replace('bald: <internal>:', '<internal>:')
            return [re.sub(r'^.*?(trace-[^/: ]+\.o|trace\.a\([^)]*\)|image-\d+): ', r'\1: ', line)
                    for line in text.splitlines() if re.search(r'(?:definition of|reference to|lazy definition of) (provider|alias|unused)$', line)]
        for personality in ['gnu', 'lld']:
            for inputs in [[entry, archive], [archive, entry], [archive, entry, '--undefined=provider'], [weak_entry, archive],
                           [entry, weak, archive], [entry, '--as-needed', dso],
                           [entry, '--no-as-needed', dso, weak], [entry, provider]]:
                if personality == 'gnu' and inputs == [archive, entry]:
                    # This row exercises LLD's backward archive extraction.
                    continue
                for symbol in ['provider', 'alias', 'unused']:
                    with self.subTest(personality=personality, inputs=list(map(str, inputs)), symbol=symbol):
                        _, reference = self.link(personality, inputs, ['--trace-symbol='+symbol])
                        for _ in range(2):
                            _, candidate = self.link('bald-'+personality, inputs,
                                                     ['--trace-symbol='+symbol, '--stats'], self.root/'traced', cache=True)
                            self.assertEqual(lines(candidate), lines(reference))
        # A changed archive must report its current symbol table, not retained providers.
        provider.write_bytes(unused.read_bytes())
        self.tool(['llvm-ar', 'rcs', archive, provider, unused])
        _, result = self.link('bald-lld', [entry, archive], ['--trace-symbol=provider', '--stats'],
                              self.root/'traced', success=False, cache=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any('definition of provider' in line for line in lines(result)))

    def test_f232_versioned_ir_and_repeated_trace_requests(self):
        import re
        entry = self.source('trace-entry.s', '.text\n.globl _start\n_start:call provider\nret\n')
        script = self.root/'versions.map'
        script.write_text('V1 { global: provider; alias; };')
        for thin in [False, True]:
            obj = self.source('trace-ir.c', 'int provider(void){return 42;} int alias(void) __attribute__((alias("provider")));',
                              ['-fPIC'] + (['-flto=thin'] if thin else []))
            for personality in ['gnu', 'lld']:
                plugin = []
                if personality == 'gnu' and thin:
                    libdir = self.tool([os.environ.get('LLVM_CONFIG', 'llvm-config'), '--libdir']).stdout.strip()
                    plugin = ['-plugin', str(Path(libdir)/'LLVMgold.so')]
                reference, _ = self.link(personality, [obj], ['-shared', '-m', 'elf_x86_64', *plugin, '--version-script='+str(script)])
                for inputs in [[entry, obj], [entry, reference]]:
                    flags = ['-m', 'elf_x86_64', *plugin, '--trace-symbol=provider', '--trace-symbol=provider', '--trace-symbol=alias']
                    results = []
                    for driver in [personality, 'bald-'+personality]:
                        _, status = self.link(driver, inputs, flags)
                        lines = []
                        for line in (status.stdout+status.stderr).splitlines():
                            if re.search(r'(definition of|reference to) (provider|alias)$', line):
                                # Compare current occurrences; generated backend paths
                                # are implementation-specific temporary names.
                                line = line.removeprefix('bald: ').removeprefix('ld: ')
                                if 'lto-llvm-' in line or '.lto.' in line or '/bald-lto-codegen-' in line:
                                    line = '<backend>: '+line.split(': ', 1)[1]
                                line = re.sub(r'^.*?((?:trace-[^/ ]+\.o(?: \(symbol from plugin\))?|image-\d+)): ', r'\1: ', line)
                                lines.append(line)
                        results.append(lines)
                    self.assertEqual(*results, (thin, personality, inputs))

    def test_f232_explicit_versioned_references_keep_display_identity(self):
        obj = self.source('version-provider.s', '.text\n.globl provider\nprovider:ret\n')
        version = self.root/'version.map'
        version.write_text('V1 { global: provider; };')
        dso = self.link('gnu', [obj], ['-shared', '--version-script='+str(version)])[0]
        entry = self.source('version-entry.s', '.text\n.globl _start\n.symver need,provider@V1\n_start:call need\nret\n')
        for personality in ['gnu', 'lld']:
            for symbols in [['provider@V1'], ['provider@V1', 'provider'], ['provider', 'provider@V1']]:
                results = []
                for driver in [personality, 'bald-'+personality]:
                    _, status = self.link(driver, [entry, dso], ['--trace-symbol='+name for name in symbols])
                    results.append([line.removeprefix('bald: ').removeprefix('ld: ')
                                    for line in (status.stdout+status.stderr).splitlines() if 'provider' in line])
                self.assertEqual(*results)

    @staticmethod
    def tls_identity(elf):
        value, size, kind, binding, section, _ = elf.symbols()['t']
        tls = [p for p in elf.segments if p[0] == 7]
        if section < len(elf.headers) and tls:
            value = (value - elf.headers[section][3] + tls[0][3]) % (1 << 64)
        return value, size, kind, binding

    def test_f229_tls_section_identity_through_partial_links(self):
        cases = [
            '.section .tdata,"awT",@progbits\n.globl t\n.type t,@tls_object\nt:.quad 17\n',
            '.section .tbss,"awT",@nobits\n.globl t\n.type t,@tls_object\nt:.zero 0\n',
            '.data\n.globl t\n.type t,@tls_object\nt:.quad 17\n',
            '.data\n.globl t\n.type t,@tls_object\nt:.quad 17\n.section .tdata,"awT",@progbits\n.quad 19\n',
            '.globl t\n.type t,@tls_object\n.set t,123\n',
        ]
        for index, source in enumerate(cases):
            obj = self.source('tls.s', source)
            for partial in [False, True]:
                for personality in ['gnu', 'lld']:
                    with self.subTest(case=index, partial=partial, personality=personality):
                        results = []
                        for driver in [personality, 'bald-' + personality]:
                            inputs = [obj]
                            if partial:
                                part, pr = self.link(driver, inputs, ['-r'], success=False)
                                if pr.returncode != 0:
                                    results.append((False, None))
                                    continue
                                inputs = [part]
                            image, result = self.link(driver, inputs, ['-shared'], success=False)
                            results.append((result.returncode == 0,
                                            self.tls_identity(Elf(image)) if result.returncode == 0 else None))
                        self.assertEqual(results[0], results[1])

    def test_f229_native_tls_has_per_thread_storage(self):
        code_source = '__thread long value = 17; __thread char gap[64] __attribute__((aligned(32)));\n' \
                          'long get(void) { return value + gap[0]; }\n' \
                          'void set(long v) { value = v; }\n'
        obj = self.source('thread.c', code_source,
                          ['-fPIC'])
        code = ('import ctypes,threading,sys; d=ctypes.CDLL(sys.argv[1]); '
                'd.get.restype=ctypes.c_long; d.set.argtypes=[ctypes.c_long]; '
                'assert d.get()==17; barrier=threading.Barrier(3); values=[]\n'
                'def worker(v):\n d.set(v); barrier.wait(); values.append(d.get())\n'
                'threads=[threading.Thread(target=worker,args=(v,)) for v in (31,47,59)]\n'
                '[t.start() for t in threads]; [t.join() for t in threads]; '
                'assert sorted(values)==[31,47,59]; assert d.get()==17\n')
        llvm_libdir = self.tool([os.environ.get('LLVM_CONFIG', 'llvm-config'), '--libdir']).stdout.strip()
        for thin in [False, True]:
            if thin:
                obj = self.source('thread-thin.c', code_source, ['-fPIC', '-flto=thin'])
            for driver in ['gnu', 'lld', 'bald-gnu', 'bald-lld']:
              with self.subTest(driver=driver, thin=thin):
                flags = ['-shared', '-m', 'elf_x86_64']
                if thin and driver in ['gnu', 'bald-gnu']:
                    flags += ['-plugin', str(Path(llvm_libdir) / 'LLVMgold.so')]
                image, _ = self.link(driver, [obj], flags)
                self.tool([sys.executable, '-c', code, image])
                tls = [p for p in Elf(image).segments if p[0] == 7]
                self.assertEqual(len(tls), 1)
                self.assertGreater(tls[0][6], tls[0][5])
                self.assertGreaterEqual(tls[0][7], 32)

    def test_f256_exclude_groups_keep_and_references(self):
        for grouped in [False, True]:
            flags = 'aGe' if grouped else 'ae'
            group = ',signature,comdat' if grouped else ''
            obj = self.source('exclude.s', '.text\n.globl _start\n_start:ret\n'
                              f'.section .omit,"{flags}",@progbits{group}\n'
                              '.globl hidden\nhidden:.quad 0x76543210\n')
            for partial, keep in [(False, False), (False, True), (True, False), (True, True)]:
                script = self.root / 'exclude.ld'
                script.write_text('SECTIONS { .text : { *(.text) } .omit : { KEEP(*(.omit)) } }')
                for personality in ['gnu', 'lld']:
                    with self.subTest(grouped=grouped, partial=partial, keep=keep, personality=personality):
                        results = []
                        for driver in [personality, 'bald-' + personality]:
                            args = (['-r'] if partial else []) + (['-T', script] if keep else [])
                            image, r = self.link(driver, [obj], args, success=False)
                            results.append((r.returncode == 0, '.omit' in Elf(image).sections if r.returncode == 0 else None))
                        self.assertEqual(results[0], results[1])

    def test_f256_shared_dangling_reference_policy(self):
        obj = self.source('excluded-runtime.s', '.text\n.globl read_value\nread_value:ret\n'
                          '.data\n.globl pointer\npointer:.quad hidden\n'
                          '.section .omit,"ae",@progbits\n.globl hidden\nhidden:.long 17\n')
        image, _ = self.link('gnu', [obj], ['-shared'])
        elf = Elf(image)
        self.assertNotIn('hidden', elf.symbols(dynamic=True))
        # GNU silently resolves the discarded target to image-relative zero;
        # it does not create a dynamic import that a provider could satisfy.
        self.assertEqual(elf.bytes_at(elf.symbols()['pointer'][0], 8), bytes(8))
        relocation = self.tool(['llvm-readelf', '-rW', image]).stdout
        self.assertRegex(relocation, r'R_X86_64_RELATIVE\s+0')
        _, status = self.link('bald-gnu', [obj], ['-shared'], success=False)
        self.assertNotEqual(status.returncode, 0)
        self.assertIn('discarded', status.stderr)
        obj = self.source('excluded-loader.s', '.text\n.globl read_value\nread_value:\n'
                          'mov pointer@GOTPCREL(%rip),%rax;mov (%rax),%rax;mov (%rax),%eax;ret\n'
                          '.data\n.globl pointer\npointer:.quad hidden\n'
                          '.section .omit,"ae",@progbits\n.globl hidden\nhidden:.long 17\n')
        provider = self.source('excluded-provider.c', 'int hidden=42;', ['-fPIC'])
        provider = self.link('gnu', [provider], ['-shared'])[0]
        for driver in ['lld', 'bald-lld']:
            image, _ = self.link(driver, [obj], ['-shared'])
            self.assertEqual(Elf(image).symbols(dynamic=True)['hidden'][4], 0)
            relocation = self.tool(['llvm-readelf', '-rW', image]).stdout
            self.assertRegex(relocation, r'R_X86_64_64\s+0+\s+hidden')
            self.tool([sys.executable, '-c', 'import ctypes,sys;assert ctypes.CDLL(sys.argv[1]).read_value()==42', image],
                      env={'LD_PRELOAD': str(provider)})
            _, status = self.link(driver, [obj], ['-shared', '-z', 'defs'], success=False)
            self.assertNotEqual(status.returncode, 0)


    def test_f256_link_order_and_retained_relocations(self):
        for referenced in [False, True]:
            obj = self.source('exclude-order.s', '.text\n.globl _start\n_start:ret\n'
                              '.data\n' + ('.quad hidden\n' if referenced else '.quad 0\n')
                              + '.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n'
                              '.section .linked,"ao",@progbits,.omit\n.quad 23\n')
            for flags in [[], ['-shared'], ['-r'], ['--gc-sections']]:
                for personality in ['gnu', 'lld']:
                    with self.subTest(referenced=referenced, flags=flags, personality=personality):
                        results = []
                        for driver in [personality, 'bald-' + personality]:
                            path, result = self.link(driver, [obj], flags, success=False)
                            if result.returncode:
                                results.append((False, None))
                            else:
                                elf = Elf(path)
                                sections = {name for name in elf.sections if name in {'.omit', '.linked'}}
                                if '-r' in flags and '.linked' in sections:
                                    self.assertEqual(elf.headers[elf.sections['.linked'][6]], elf.sections['.omit'])
                                results.append((True, sections))
                        if referenced and flags == ['-shared'] and personality == 'gnu':
                            self.assertEqual(results, [(True, set()), (False, None)])
                        else:
                            self.assertEqual(*results)


if __name__ == '__main__':
    unittest.main()
