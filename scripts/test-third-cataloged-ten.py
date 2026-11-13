#!/usr/bin/env -S uv run --managed-python --script
"""Ten more cataloged defects, with the previous batch retained as guards."""
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import unittest

from script_support import load_script
from reference_lld import reference_lld

base = load_script('test-second-cataloged-ten.py', 'second_cataloged_ten')


class ThirdTen(base.CatalogedTen):
    def cobj(self, name, source, *flags, target='x86_64-linux-gnu'):
        (self.root / f'{name}.c').write_text(source)
        self.run_tool(['clang', f'--target={target}', '-c', f'{name}.c',
                       '-o', f'{name}.o', *flags])
        return f'{name}.o'

    def test_third_A6_5_placed_data_keeps_separate_headers(self):
        data = self.obj('data', '.data\n.quad 7\n.bss\n.zero 8\n'
                        '.section .note.GNU-stack,"",@progbits\n')
        for pair in self.elf_linkers():
            for linker in pair:
                for option in ['-Tdata=0x600000', '-Tbss=0x700000',
                               '--section-start=.missing=0x800000']:
                    self.run_tool([linker, '-o', 'out', 'entry.o', data,
                                   '-z', 'separate-code', option])
                    loads = [line for line in self.read('-lW').splitlines() if ' LOAD ' in line]
                    self.assertNotIn('E', loads[0], loads)
                    self.assertIn('R', loads[0])

    def test_third_X10_5_relocatable_gc(self):
        dead = self.obj('dead', '.section .text.dead,"ax",@progbits\n'
                        '.globl dead\ndead: ret\n.section .note.GNU-stack,"",@progbits\n')
        for pair in self.elf_linkers():
            for linker in pair:
                self.run_tool([linker, '-r', '--gc-sections', '-u', '_start',
                               '-o', 'out', 'entry.o', dead])
                self.assertIn('_start', self.symbols())
                self.assertNotIn('dead', self.symbols())
                self.assertNotIn('.text.dead', self.read('-SW'))
                self.run_tool([linker, '-r', '-o', 'out', 'entry.o', dead])
                self.assertIn('dead', self.symbols())
                self.run_tool([linker, '-r', '--gc-sections', '-e', '_start',
                               '-o', 'out', 'entry.o', dead])
                self.assertNotIn('dead', self.symbols())
                if linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                    self.run_tool([linker, '-r', '--gc-sections', '-o', 'out', 'entry.o', dead])
                    self.assertNotIn('_start', self.symbols())
        result = self.run_tool([self.root / 'bald', '-r', '--gc-sections',
                               '-o', 'out', 'entry.o', dead], success=False)
        self.assertEqual(result.returncode, 1)

    def test_third_X10_5_collected_shared_marker(self):
        obj = self.obj('marker', '.section cid,"a",@progbits\n.byte 1\n'
                       '.data\n.globl ptr\nptr: .quad __start_cid\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', '--gc-sections', '-z', 'start-stop-gc',
                           '-o', 'out', obj])
            self.assertRegex(self.read('--dyn-syms', '-W'),
                             r'GLOBAL\s+DEFAULT\s+UND\s+__start_cid')
            result = self.run_tool([linker, '-shared', '--gc-sections', '-z', 'start-stop-gc',
                                    '--no-undefined', '-o', 'out', obj], success=False)
            self.assertEqual(result.returncode, 1)
            self.run_tool([linker, '-shared', '--gc-sections', '-z', 'start-stop-gc',
                           '--no-undefined', '--unresolved-symbols=ignore-all', '-o', 'out', obj])
            self.assertRegex(self.read('--dyn-syms', '-W'),
                             r'GLOBAL\s+DEFAULT\s+UND\s+__start_cid')
            self.run_tool([linker, '-shared', '--gc-sections', '-z', 'nostart-stop-gc',
                           '-o', 'out', obj])
            self.assertNotEqual(self.symbols()['__start_cid'], 0)

    def test_third_X10_5_folded_defsym_alias(self):
        obj = self.obj('fold', '.section .text.g1,"ax",@progbits\n.globl g1\n'
                       '.type g1,@function\ng1: ret\n.section .text.g2,"ax",@progbits\n'
                       '.globl g2\n.type g2,@function\ng2: ret\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '--icf=all', '--defsym=alias=g2', '-o', 'out', 'entry.o', obj])
            self.assertIn('alias', self.symbols())
            values = self.symbols()
            self.assertEqual(values['alias'], values['_start'])

    def test_third_X8_19_merge_string_temporaries(self):
        (self.root / 'strings.s').write_text('.section .rodata.str1.1,"aMS",@progbits,1\n'
                                            '.Lstr: .asciz "string"\n.data\n.quad .Lstr\n'
                                            '.section .note.GNU-stack,"",@progbits\n')
        self.run_tool(['clang', '-c', '-Wa,-L', 'strings.s', '-o', 'strings.o'])
        self.assertIn('.Lstr', self.run_tool(['readelf', '-sW', 'strings.o']).stdout)
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-r', '-o', 'out', 'strings.o'])
            self.assertNotIn('.Lstr', self.symbols())
            self.assertRegex(self.read('-rW'), r'R_X86_64_64\s+.*\.rodata.str1.1')
            self.run_tool([linker, '-o', 'out', 'entry.o', 'out'])
            self.assertIn('73747269', self.read('-x', '.rodata'))

    def test_third_A20_2_hidden_weak_pic_function(self):
        (self.root / 'wasm-ld').symlink_to(base.BINARY)
        obj = self.cobj('weak_func', 'extern int f(void) __attribute__((weak,visibility("hidden")));'
                        'int (*get(void))(void){return f;}', '-fPIC', '-O1', target='wasm32')
        # Pinned wasm-ld 23 crashes on this valid hidden-weak PIC case.
        result = subprocess.run([str(self.root / 'wasm-ld'), '--shared', '--export=get',
                                 '-o', 'module.wasm', obj], cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stderr)
        js = ('const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync("module.wasm"));'
              'console.log(JSON.stringify(WebAssembly.Module.imports(m)));')
        imports = json.loads(self.run_tool(['node', '-e', js]).stdout)
        self.assertFalse(any(i['name'] == 'f' for i in imports), imports)
        execute = ('const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync("module.wasm"));'
                   'const env={memory:new WebAssembly.Memory({initial:2}),'
                   '__indirect_function_table:new WebAssembly.Table({initial:10,element:"anyfunc"}),'
                   '__memory_base:0,__table_base:1};'
                   'console.log(new WebAssembly.Instance(m,{env}).exports.get());')
        self.assertEqual(self.run_tool(['node', '-e', execute]).stdout.strip(), '0')
        # Default-visibility weak PIC functions must still be loader imports.
        ordinary = self.cobj('default_weak', 'extern int f(void) __attribute__((weak));'
                             'int (*get(void))(void){return f;}', '-fPIC', '-O1', target='wasm32')
        for linker in [reference_lld('wasm-ld'), self.root / 'wasm-ld']:
            result = subprocess.run(list(map(str, [linker, '--shared', '--export=get',
                                    '-o', 'module.wasm', ordinary])), cwd=self.root,
                                    env=self.env, capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stderr)
            imports = json.loads(self.run_tool(['node', '-e', js]).stdout)
            self.assertTrue(any(i['module'] == 'GOT.func' and i['name'] == 'f' for i in imports))

    def test_third_X15_4_folded_debug_tombstones(self):
        obj = self.cobj('debug', 'int g1(void){return 42;} int g2(void){return 42;}'
                        'void _start(void){__asm__ volatile("syscall"::"a"(60),"D"(0));'
                        '__builtin_unreachable();}', '-g', '-gdwarf-4', '-O1',
                        '-ffunction-sections', '-fno-pic', '-fno-asynchronous-unwind-tables')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '--icf=all', '-o', 'out', obj])
            dwarf = self.run_tool(['llvm-dwarfdump', '--debug-info', 'out']).stdout
            pcs = []
            for record in dwarf.split('DW_TAG_subprogram')[1:]:
                if re.search(r'DW_AT_name\s+\("g[12]"\)', record):
                    pcs.append(int(re.search(r'DW_AT_low_pc\s+\(0x([0-9a-f]+)\)', record)[1], 16))
            self.assertEqual(len(pcs), 2)
            self.assertEqual(sum(pc == 0 for pc in pcs), 1, dwarf)
            ranges = self.run_tool(['llvm-dwarfdump', '--debug-ranges', 'out']).stdout
            self.assertRegex(ranges, r'0000000000000001\s+0000000000000001')
            line = self.run_tool(['llvm-dwarfdump', '--debug-line', 'out']).stdout
            self.assertNotIn('0x0000000000000000', line)

    def test_third_X8_18_plain_defsym_decimal(self):
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            for text, expected in [('010', 10), ('017', 17), ('009', 9), ('+020', 20)]:
                for option in [[f'--defsym=value={text}'], ['--defsym', f'value={text}']]:
                    self.run_tool([linker, '-o', 'out', 'entry.o', *option])
                    self.assertEqual(self.symbols()['value'], expected)
        # GNU retains its octal convention.
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', '--defsym=value=010'])
            self.assertEqual(self.symbols()['value'], 8)

    def test_third_X19_6_dso_symbol_trace(self):
        obj = self.obj('dso', '.text\n.globl libfn\n.type libfn,@function\nlibfn: ret\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        self.run_tool([base.GNU, '-shared', '-o', 'lib.so', obj])
        use = self.obj('use', '.text\n.globl _start\n_start: call libfn\nret\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for linker in [base.GNU, self.root / 'bald']:
            result = self.run_tool([linker, '-o', 'out', use, 'lib.so', '-y', 'libfn'])
            self.assertIn('use.o: reference to libfn', result.stderr)
            self.assertIn('lib.so: definition of libfn', result.stderr)

    def test_third_X19_6_lld_arm_without_vfp_tag(self):
        for name, target, flags in [('hard', 'armv7-linux-gnueabihf', 0x05000400),
                                    ('soft', 'armv7-linux-gnueabi', 0x05000200)]:
            self.obj(name, f'.text\n.globl {name}\n{name}: bx lr\n', target)
            data = bytearray((self.root / f'{name}.o').read_bytes())
            struct.pack_into('<I', data, 36, flags)
            (self.root / f'{name}.o').write_bytes(data)
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-e', 'hard', '-o', 'out', 'hard.o', 'soft.o'])
        for name, tag in [('tag_hard', 1), ('tag_soft', 0)]:
            self.obj(name, f'.eabi_attribute 28, {tag}\n.text\n.globl {name}\n{name}: bx lr\n',
                     'armv7-linux-gnueabi')
            data = bytearray((self.root / f'{name}.o').read_bytes())
            struct.pack_into('<I', data, 36, 0x05000400 if tag else 0x05000200)
            (self.root / f'{name}.o').write_bytes(data)
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            result = self.run_tool([linker, '-e', 'tag_hard', '-o', 'out',
                                    'tag_hard.o', 'tag_soft.o'], success=False)
            self.assertEqual(result.returncode, 1)
        # GNU accepts these bare assembly inputs despite their header flags.
        gnu = shutil.which('arm-linux-gnueabihf-ld') or shutil.which('arm-linux-gnueabi-ld')
        for linker in ([gnu] if gnu else []) + [self.root / 'bald']:
            self.run_tool([linker, '-e', 'hard', '-o', 'out', 'hard.o', 'soft.o'])


if __name__ == '__main__':
    unittest.main()
