#!/usr/bin/env python3
"""GNU bounds and sibling PROVIDE/DSO/target-symbol reference regressions.

Usage: test-correctness-outside-symbols.py BALD [unittest selectors]
Cross-target methods require ARM, PowerPC and SH4 GNU binutils on PATH.
"""
from pathlib import Path
import shutil
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
BOUNDS = ('_edata', '__bss_start', '_end')


class Symbols(Audit):
    def successful(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, output=output, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def symbols(self, image, dynamic=False):
        rows = self.checked(['readelf', '--dyn-syms' if dynamic else '--syms', '-W', image])
        result = {}
        for line in rows.decode().splitlines():
            row = line.split()
            if len(row) == 8 and row[0][:-1].isdigit() and row[0].endswith(':'):
                result[row[7]] = (int(row[1], 16), row[3], row[4], row[5], row[6])
        return result

    def data_values(self, parsed, count):
        """Apply the simple absolute/relative data records used by this fixture."""
        header, data = parsed['sections']['.data']
        endian = parsed['endian']
        values = list(struct.unpack_from(endian + str(count) + 'I', data))
        symbols = parsed['sections'].get('.dynsym', (None, b''))[1]
        for name in ('.rel.dyn', '.rela.dyn'):
            if name not in parsed['sections']:
                continue
            rela = name.startswith('.rela')
            records = parsed['sections'][name][1]
            for offset in range(0, len(records), 12 if rela else 8):
                address, info = struct.unpack_from(endian + 'II', records, offset)
                index = (address - header[3]) // 4
                if not 0 <= index < count or address != header[3] + index * 4:
                    continue
                addend = struct.unpack_from(endian + 'i', records, offset + 8)[0] if rela else values[index]
                symbol = info >> 8
                value = struct.unpack_from(endian + 'I', symbols, symbol * 16 + 4)[0] if symbol else 0
                values[index] = (value + addend) & 0xffffffff
        return values

    def test_F1044_unreferenced_bounds_in_symbols_and_exports(self):
        obj = self.obj('main', '.globl _start\n_start: ret\n.data\n.quad 42\n.bss\n.zero 16\n')
        library = self.obj('library', '.globl unused\nunused: ret\n')
        dso = self.successful('bald', [library], ['-shared'], True, 'libunused.so')
        for flags in (['-static'], ['-pie'], ['-E'], ['-pie', '-E']):
            for reference in (True, False):
                image = self.successful('bald', [obj, *([dso] if '-E' in flags else [])], flags, reference)
                parsed, symbols = elf(image), self.symbols(image)
                data = parsed['sections']['.data'][0]
                bss = parsed['sections']['.bss'][0]
                expected = (data[3] + data[5], bss[3], bss[3] + bss[5])
                for name, address in zip(BOUNDS, expected):
                    self.assertIn(name, symbols, (flags, reference, name))
                    self.assertEqual(symbols[name][0], address, (flags, reference, name))
                    self.assertEqual(symbols[name][1:4], ('NOTYPE', 'GLOBAL', 'DEFAULT'))
                    self.assertNotEqual(symbols[name][4], 'UND')
                if '-E' in flags:
                    exported = self.symbols(image, dynamic=True)
                    for name in BOUNDS:
                        self.assertEqual(exported[name][0], symbols[name][0])

    def test_F1044_personality_output_and_replacing_script_controls(self):
        obj = self.obj('main', '.globl _start\n_start: ret\n.data\n.quad 42\n')
        script = self.root / 'replace.ld'
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) } }')
        for flavor, flags in [('ld.lld', []), ('bald', ['-shared']),
                              ('bald', ['-r']), ('bald', ['-T', script])]:
            for reference in (True, False):
                symbols = self.symbols(self.successful(flavor, [obj], flags, reference))
                self.assertTrue(set(BOUNDS).isdisjoint(symbols), (flavor, flags, reference))

    def test_F1044_defaults_replace_input_definitions_and_defsym(self):
        for binding in ('globl', 'weak'):
            obj = self.obj('definitions', f'.globl _start\n_start: ret\n.data\n.{binding} _end,_edata,__bss_start\n'
                           '_end: .quad 1\n_edata: .quad 2\n__bss_start: .quad 3\n.bss\n.zero 16\n')
            for flags in ([], ['--defsym=_end=0x1234']):
                for reference in (True, False):
                    image = self.successful('bald', [obj], flags, reference)
                    parsed, symbols = elf(image), self.symbols(image)
                    bss, data = parsed['sections']['.bss'][0], parsed['sections']['.data'][0]
                    self.assertEqual(symbols['_end'][0], bss[3] + bss[5], (binding, flags, reference))
                    self.assertEqual(symbols['_edata'][0], data[3] + data[5])
                    self.assertEqual(symbols['__bss_start'][0], bss[3])
                    for name in BOUNDS:
                        self.assertEqual(symbols[name][2], 'GLOBAL')

    def test_F1044_dlsym_runtime_and_retained_replay(self):
        source = self.root / 'runtime.c'
        source.write_text('#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <stdint.h>\n'
                          'int payload=42; char zeroed[32];\n'
                          'int main(void){uintptr_t d=(uintptr_t)dlsym(RTLD_DEFAULT,"_edata");'
                          'uintptr_t b=(uintptr_t)dlsym(RTLD_DEFAULT,"__bss_start");'
                          'uintptr_t e=(uintptr_t)dlsym(RTLD_DEFAULT,"_end");'
                          'return d && d<=b && b<e && (uintptr_t)zeroed>=b && '
                          '(uintptr_t)(zeroed+32)<=e ? payload : 1;}\n')
        obj = source.with_suffix('.o')
        self.checked(['gcc', '-fPIE', '-c', source, '-o', obj])
        for reference in (True, False):
            directory = self.root / ('gnu' if reference else 'candidate')
            directory.mkdir()
            (directory / 'ld').symlink_to(shutil.which('ld') if reference else self.binary)
            command = ['gcc', '-B' + str(directory) + '/', '-pie', '-rdynamic', obj, '-ldl', '-o', directory / 'image']
            self.checked(command)
            self.assertEqual(self.tool([directory / 'image']).returncode, 42)
        # Keep the output path stable while changing data and symbol export policy.
        obj = self.obj('retained', '.globl _start\n_start: mov $60,%eax\nmov $42,%edi\nsyscall\n.data\n.quad 7\n.bss\n.zero 16\n')
        for flags in (['-static'], ['-static', '-E'], ['-static']):
            image, _ = self.compare('bald', [obj], flags)
            self.assertTrue(set(BOUNDS).issubset(self.symbols(image)))
            self.assertEqual(self.tool([image]).returncode, 42)

    def test_F683_active_transitive_and_overridden_provides(self):
        for placement in ('top', 'sections', 'output'):
            for demand in ('unused', 'relocation', 'forced', 'overridden', 'chain'):
                source = '.globl _start\n_start: ret\n'
                if demand in ('relocation', 'chain'):
                    source += '.quad ' + ('outer' if demand == 'chain' else 'alias') + '\n'
                if demand == 'overridden':
                    source += '.data\n.globl alias\nalias: .quad 0\n'
                source += '.section .text.handler,"ax"\n.globl handler\nhandler: ret\n'
                obj = self.obj('gc', source)
                declarations = 'PROVIDE_HIDDEN(alias = handler); PROVIDE(outer = alias);'
                script = self.root / 'gc.ld'
                script.write_text('ENTRY(_start) ' + (declarations if placement == 'top' else '') +
                                  ' SECTIONS { . = 0x10000; ' + (declarations if placement == 'sections' else '') +
                                  ' .text : { *(.text*) ' + (declarations if placement == 'output' else '') +
                                  ' } .data : { *(.data*) } }')
                flags = ['--gc-sections', '-T', script, *(['-u', 'alias'] if demand == 'forced' else [])]
                observations = []
                for reference in (True, False):
                    symbols = self.symbols(self.successful('ld.lld', [obj], flags, reference))
                    observations.append({n for n in ('handler', 'alias', 'outer') if n in symbols})
                self.assertEqual(*observations, (placement, demand))
                self.assertEqual('handler' in observations[0], demand in ('relocation', 'forced', 'chain'))

    def test_F721_arm_ppc_sh4_default_bounds(self):
        cases = [
            ('armv7a-linux-gnueabihf', 'arm-linux-gnueabihf-ld',
             ['__data_start', '__bss_start__', '__bss_end__', '_bss_end__', '__end__'], '.bss'),
            ('powerpc-linux-gnu', 'powerpc-linux-gnu-ld',
             ['__sbss_start', '___sbss_start', '__sbss_end', '___sbss_end'], '.sbss'),
            ('sh4', 'sh4-linux-gnu-ld', ['__data_start'], '.bss'),
        ]
        for target, reference, names, section in cases:
            self.assertTrue(Path(reference).is_file() or shutil.which(reference), reference)
            for weak, populated in ((weak, populated) for weak in (False, True) for populated in (False, True)):
                source = '.text\n.globl _start\n_start: .byte 0,0,0,0\n.data\n' + ('.weak ' + ','.join(names) + '\n' if weak else '')
                source += '.long ' + ','.join(names) + '\n'
                if populated:
                    source += f'.section {section},"aw",%nobits\n.zero 16\n'
                if target == 'sh4':
                    assembly, obj = self.root / 'sh.s', self.root / 'sh.o'
                    assembly.write_text(source.replace('%nobits', '@nobits'))
                    self.checked(['sh4-linux-gnu-as', assembly, '-o', obj])
                else:
                    obj = self.obj('target', source, target)
                for flags in (['-static'], ['-pie'], ['-shared']):
                    for candidate in (False, True):
                        image = self.root / 'target.out'
                        tool = self.root / 'bald' if candidate else reference
                        self.checked([tool, *(['--no-fork', '--threads=1'] if candidate else []), *flags, obj, '-o', image])
                        parsed = elf(image)
                        values = self.data_values(parsed, len(names))
                        for name, value in zip(names, values):
                            data = parsed['sections']['.data'][0]
                            if name == '__data_start':
                                expected = data[3]
                            elif populated:
                                header = parsed['sections'][section][0]
                                expected = header[3] + (header[5] if 'end' in name else 0)
                            else:
                                expected = data[3] + data[5]
                                if target == 'powerpc-linux-gnu' and '.got' in parsed['sections']:
                                    got = parsed['sections']['.got'][0]
                                    expected = max(expected, got[3] + got[5])
                            if target == 'powerpc-linux-gnu' and '-shared' in flags:
                                expected = 0
                                self.assertEqual(self.symbols(image)[name][4], 'UND')
                            self.assertEqual(value, expected, (target, weak, populated, flags, candidate, name))

    def test_F721_arm_both_iplt_spellings_and_wrong_target_controls(self):
        names = ['__rel_iplt_start', '__rel_iplt_end', '__rela_iplt_start', '__rela_iplt_end']
        obj = self.obj('iplt', '.globl _start\n_start: bx lr\n.data\n.long ' + ','.join(names) + '\n', 'armv7a-linux-gnueabihf')
        for candidate in (False, True):
            image = self.root / 'iplt.out'
            self.checked([self.root / 'bald' if candidate else 'arm-linux-gnueabihf-ld', '-static', obj, '-o', image])
            symbols = self.symbols(image)
            self.assertTrue(set(names).issubset(symbols))
        obj = self.obj('wrong', '.globl _start\n_start: ret\n.data\n.quad __data_start, __sbss_start\n')
        for reference in (True, False):
            result, _ = self.link('bald', [obj], ['-static'], reference=reference)
            self.assertNotEqual(result.returncode, 0)

    def test_F735_dso_definitions_demand_runtime_markers_and_provide(self):
        library = self.root / 'library.c'
        library.write_text('int __attribute__((used,section("wsec"))) library_value=5;'
                           'extern int __start_wsec[],__stop_wsec[];'
                           'int provided=9; int marker(void){return __start_wsec[0];}')
        lib = self.root / 'libmarkers.so'
        self.checked(['gcc', '-fPIC', '-shared', library, '-o', lib])
        main = self.root / 'main.c'
        main.write_text('#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <stdint.h>\n'
                        'int __attribute__((used,section("wsec"))) executable_value=6;'
                        'int main(void){int *p=dlsym(RTLD_DEFAULT,"__start_wsec");'
                        'return p && *p==6 && (uintptr_t)dlsym(RTLD_DEFAULT,"provided")==0x1234 ? 42:1;}')
        obj = main.with_suffix('.o')
        self.checked(['gcc', '-c', '-fPIE', main, '-o', obj])
        script = self.root / 'provide.ld'
        script.write_text('PROVIDE(provided = 0x1234);')
        for flavor in ('bald', 'ld.lld'):
            for keep in (True, False):
                expected = None
                for reference in (True, False):
                    directory = self.root / (flavor + str(reference) + str(keep))
                    directory.mkdir()
                    linker = directory / ('ld' if flavor == 'bald' else 'ld.lld')
                    linker.symlink_to((shutil.which('ld') if flavor == 'bald' else reference_lld(flavor)) if reference else self.root / flavor)
                    banner = self.checked([linker, '--version'])
                    self.assertIn(b'GNU ld' if flavor == 'bald' else b'LLD', banner)
                    image = directory / 'image'
                    self.checked(['gcc', '-B' + str(directory) + '/',
                                  *(['-fuse-ld=lld'] if flavor == 'ld.lld' else []), obj,
                                  '-Wl,--no-as-needed' if keep else '-Wl,--as-needed', lib,
                                  script, '-Wl,-rpath,' + str(self.root), '-ldl', '-o', image])
                    # Nomination and --as-needed interact differently by frontend.
                    symbols = self.symbols(image, dynamic=True)
                    parsed = elf(image)
                    if '__start_wsec' in symbols:
                        self.assertEqual(symbols['__start_wsec'][0], parsed['sections']['wsec'][0][3])
                    if 'provided' in symbols:
                        self.assertEqual(symbols['provided'][0], 0x1234)
                    observed = ('__start_wsec' in symbols, 'provided' in symbols, self.tool([image]).returncode)
                    if reference:
                        expected = observed
                    else:
                        self.assertEqual(observed, expected, (flavor, keep))
                    if keep:
                        self.assertEqual(observed, (True, True, 42))


if __name__ == '__main__':
    unittest.main()
