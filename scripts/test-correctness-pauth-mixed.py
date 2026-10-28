#!/usr/bin/env python3
"""Decode mixed ordinary/AUTH GOT and TLSDESC slots and execute real PAC.

Pinned LLD23 supplies single-form controls; its same-symbol mixed refusal is
recorded separately. Mixed correctness uses ELF/instruction decoding and a
standard-relocation consumer under qemu, including big-endian and warm caches.
"""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--clang', default='clang')
parser.add_argument('--artifacts', type=Path, help='retain per-test inputs, outputs and link logs')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()


def symbol_tables(image):
    defined, dynamic = {}, {}
    for table, strings in [('.symtab', '.strtab'), ('.dynsym', '.dynstr')]:
        if table not in image['sections']:
            continue
        names = image['sections'][strings][1]
        rows = image['sections'][table][1]
        for at in range(0, len(rows), 24):
            name, _, _, section, value, _ = struct.unpack_from(image['endian'] + 'IBBHQQ', rows, at)
            name = names[name:].split(b'\0', 1)[0].decode()
            if section:
                defined[name] = value
            if table == '.dynsym':
                dynamic[at // 24] = name
    return defined, dynamic


def contents(image, address, size=8):
    for header, data in image['sections'].values():
        offset = address - header[3]
        if 0 <= offset and offset + size <= len(data):
            return data[offset:offset + size]
    raise AssertionError(f'unmapped address {address:#x}')


def word(image, address):
    return struct.unpack(image['endian'] + 'Q', contents(image, address))[0]


def relocations(image):
    result = {}
    _, names = symbol_tables(image)
    for section, (header, rows) in image['sections'].items():
        if header[1] == 4 and section.startswith('.rela'):
            for address, info, addend in struct.iter_unpack(image['endian'] + 'QQq', rows):
                result[address] = (info & 0xffffffff, names.get(info >> 32, ''), addend)
    for section, kind in [('.relr.dyn', 1027), ('.relr.auth.dyn', 1041)]:
        if section not in image['sections']:
            continue
        base = 0
        for (value,) in struct.iter_unpack(image['endian'] + 'Q', image['sections'][section][1]):
            if value & 1:
                places = [base + 8 * bit for bit in range(63) if value >> (bit + 1) & 1]
                base += 504
            else:
                places = [value]
                base = value + 8
            for place in places:
                addend = word(image, place)
                if kind == 1041:
                    addend &= 0xffffffff
                    if addend >= 1 << 31:
                        addend -= 1 << 32
                result[place] = (kind, '', addend)
    return result


def slot(image, label, tls=False, signed=False):
    names, _ = symbol_tables(image)
    place = names[label]
    insns = struct.unpack('<' + ('3I' if tls else '2I'), contents(image, place, 12 if tls else 8))
    imm = ((insns[0] >> 29) & 3) | (((insns[0] >> 5) & 0x7ffff) << 2)
    if imm & (1 << 20):
        imm -= 1 << 21
    base = (place & ~4095) + (imm << 12)
    offset = ((insns[2] if tls else insns[1]) >> 10) & 4095
    if not tls and not signed:
        offset <<= 3
    if tls:
        assert (((insns[1] >> 10) & 4095) << 3) == offset
    return base + offset


def reference(label, target, signed=False, tls=False):
    prefix = ('tlsdesc' if tls else 'got') + ('_auth' if signed else '')
    text = f'.globl {label}\n{label}:\n adrp x9,:{prefix}:{target}\n'
    if tls:
        # Deliberately no relaxation marker: require both real descriptors.
        text += f' ldr x1,[x9,:{prefix}_lo12:{target}]\n add x0,x9,:{prefix}_lo12:{target}\n'
    elif signed:
        text += f' add x9,x9,:{prefix}_lo12:{target}\n'
    else:
        text += f' ldr x0,[x9,:{prefix}_lo12:{target}]\n'
    return text


def references(signed, targets=('data', 'func', 'tls'), entry=False):
    text = '.arch armv8.3-a\n.section .text.live,"ax",@progbits\n'
    if entry:
        text += '.globl _start\n_start:\n'
    for target in targets:
        text += reference(('a_' if signed else 'p_') + target, target, signed, 'tls' in target)
    return text + 'ret\n'


DEFINITIONS = '''.text
.globl func
.type func,@function
func: mov x0,#42
ret
.data
.p2align 3
.globl data
data:.quad 1234
.globl alias_data
.set alias_data,data
.globl alias_func
.type alias_func,@function
.set alias_func,func
.section .tdata,"awT",@progbits
.p2align 3
.globl tls
.type tls,@tls_object
tls:.word 77
.globl alias_tls
.type alias_tls,@tls_object
.set alias_tls,tls
'''

RUNTIME_SCRIPT = '''SECTIONS {
. = 0x400000; .text : { *(.text.start) *(.text.auth_probe) *(.text*) } .iplt : { *(.iplt) }
.relr.dyn : { __relr_begin = .; *(.relr.dyn) __relr_end = .; }
.relr.auth.dyn : { __auth_relr_begin = .; *(.relr.auth.dyn) __auth_relr_end = .; }
.rela.dyn : { __rela_begin = .; *(.rela.dyn) __rela_end = .; }
.rela.plt : { __plt_begin = .; *(.rela.plt) *(.rela.iplt) __plt_end = .; }
. = ALIGN(4096); .data : { *(.data*) }
.got : { *(.got) *(.igot) *(.got.plt) *(.igot.plt) }
.tdata : { __tls_image = .; *(.tdata*) }
}'''


class MixedPAuth(unittest.TestCase):
    def setUp(self):
        if ARGS.artifacts:
            self.root = ARGS.artifacts.resolve() / self.id().split('.')[-1]
            self.root.mkdir(parents=True, exist_ok=True)
        else:
            temporary = tempfile.TemporaryDirectory(prefix='bald-pauth-mixed-')
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name)
        self.binary = self.root / 'ld.lld'
        self.binary.unlink(missing_ok=True)
        self.binary.symlink_to(ARGS.bald)
        (self.root / 'link.log').unlink(missing_ok=True)
        self.environment = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def tool(self, command, cache=False):
        environment = dict(self.environment, BALD_CACHE=str(self.root / 'cache') if cache else 'off')
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=environment,
                                capture_output=True, timeout=120)
        self.assertNotIn(b'panicked at', result.stderr)
        self.assertGreaterEqual(result.returncode, 0, (command, result.stderr))
        return result

    def obj(self, source, big=False, name='input'):
        path = self.root / (name + '.s')
        path.write_text(source)
        result = self.tool([ARGS.clang, '--target=aarch64_be-linux-gnu' if big else
                            '--target=aarch64-linux-gnu', '-c', path, '-o', path.with_suffix('.o')])
        self.assertEqual(result.returncode, 0, result.stderr)
        return path.with_suffix('.o')

    def link(self, objects, flags=(), ref=False, cache=False, output='image'):
        destination = self.root / output
        command = [reference_lld('ld.lld')] if ref else [self.binary, '--no-fork', '--threads=1']
        result = self.tool([*command, *objects, *flags, '-o', destination], cache)
        self.assertEqual(result.returncode, 0, (flags, result.stderr.decode(errors='replace')))
        with (self.root / 'link.log').open('ab') as log:
            log.write(result.stderr + b'\n')
        return destination

    def check_slots(self, path, targets, shared=False, weak=False):
        image = elf(path)
        names, _ = symbol_tables(image)
        rows = relocations(image)
        occupied, normalized = set(), []
        for target in targets:
            tls, pair = 'tls' in target, []
            for signed in [False, True]:
                address = slot(image, ('a_' if signed else 'p_') + target, tls, signed)
                cells = {address, address + 8} if tls else {address}
                self.assertFalse(occupied & cells, (target, signed, address, occupied))
                occupied |= cells
                value, row = word(image, address), rows.get(address)
                if tls:
                    self.assertIsNotNone(row, (target, signed, rows))
                    self.assertEqual(row[0], 1043 if signed else 1031)
                    if shared or weak:
                        self.assertEqual(row[1], target)
                    pair.append(row[2])
                elif shared or weak:
                    self.assertEqual(row[:2], (1042 if signed else 1025, target))
                    pair.append(row[2])
                elif row:
                    self.assertEqual(row[0], 1041 if signed else 1027)
                    self.assertEqual(row[2], names[target])
                    pair.append(row[2] - names[target])
                else:
                    self.assertFalse(signed)
                    self.assertEqual(value, names[target])
                    pair.append(value - names[target])
                if signed:
                    self.assertEqual(value >> 32, 0xa0000000 if 'data' in target else 0x80000000)
                    if tls:
                        self.assertEqual(word(image, address + 8) >> 32, 0xa0000000)
                normalized.append((target, signed, row[0] if row else 0,
                                   row[1] if row else '', pair[-1], value >> 32 if signed else 0))
            self.assertEqual(pair[0], pair[1], (target, pair))
        return normalized

    def test_same_cross_file_aliases_order_endian_and_packing(self):
        targets = ('data', 'func', 'tls', 'alias_data', 'alias_func', 'alias_tls')
        visibility = ''.join(f'.hidden {name}\n' for name in targets)
        for big in [False, True]:
            for split in [False, True]:
                if split:
                    objects = [self.obj(references(False, targets, True), big, 'plain'),
                               self.obj(references(True, targets), big, 'auth'),
                               self.obj(DEFINITIONS + visibility, big, 'defs')]
                else:
                    objects = [self.obj(references(False, targets, True) + references(True, targets) +
                                        DEFINITIONS + visibility, big)]
                for reverse in ([False, True] if split else [False]):
                    inputs = list(reversed(objects)) if reverse else objects
                    for flags in [['-static'], ['-pie'], ['-shared'], ['-pie', '--pack-dyn-relocs=relr']]:
                        with self.subTest(big=big, split=split, reverse=reverse, flags=flags):
                            self.check_slots(self.link(inputs, flags), targets if '-shared' in flags else tuple(t for t in targets if 'tls' not in t))

    def test_preemptible_imports_and_undefined_weak_records(self):
        for big in [False, True]:
            for weak in [False, True]:
                declarations = ''.join(f'.weak {name}\n' for name in ['data', 'func', 'tls']) if weak else ''
                source = references(False, entry=True) + references(True) + declarations
                source += '.type func,@function\n.type tls,@tls_object\n'
                obj = self.obj(source, big)
                for definitions in ([False, True] if not weak else [False]):
                    inputs = [obj] + ([self.obj(DEFINITIONS, big, 'defs')] if definitions else [])
                    with self.subTest(big=big, weak=weak, definitions=definitions):
                        self.check_slots(self.link(inputs, ['-shared']), ('data', 'func', 'tls'), shared=True)
                if not weak:
                    dso = self.link([self.obj(DEFINITIONS, big, 'provider')],
                                    ['-shared', '-soname', 'provider.so'], output='provider.so')
                    self.check_slots(self.link([obj, dso], ['-pie']), ('data', 'func'), shared=True)

    def test_partial_and_gc_preserve_mixed_relocations(self):
        source = references(False, entry=True) + references(True) + DEFINITIONS
        source += '.hidden data,func,tls\n'
        dead = references(False, ('missing_data', 'missing_tls')) + references(True, ('missing_data', 'missing_tls'))
        dead = dead.replace('.text.live', '.text.dead')
        dead += '.hidden p_missing_data,p_missing_tls,a_missing_data,a_missing_tls\n'
        for big in [False, True]:
            obj = self.obj(source + dead, big)
            partial = self.link([obj], ['-r'], output='partial.o')
            def types(image):
                return sorted(info & 0xffffffff for header, rows in image['sections'].values()
                              if header[1] == 4 for _, info, _ in
                              struct.iter_unpack(image['endian'] + 'QQq', rows))
            self.assertEqual(types(elf(obj)), types(elf(partial)))
            expected = None
            for inp in [obj, partial]:
                output = self.link([inp], ['-shared', '-Bsymbolic', '--gc-sections', '-e', '_start'])
                normalized = self.check_slots(output, ('data', 'func', 'tls'))
                if expected is not None:
                    self.assertEqual(normalized, expected)
                expected = normalized
                image = elf(output)
                names, _ = symbol_tables(image)
                self.assertNotIn('p_missing_data', names)
                self.assertNotIn('a_missing_tls', names)
                self.assertEqual(len(relocations(image)), 6)

    def test_reference_single_forms_and_documented_mixed_limit(self):
        for signed in [False, True]:
            obj = self.obj(references(signed, entry=True) + DEFINITIONS)
            image = elf(self.link([obj], ['-shared'], ref=True))
            rows = relocations(image)
            for target in ['data', 'func', 'tls']:
                address = slot(image, ('a_' if signed else 'p_') + target, target == 'tls', signed)
                kind = (1043 if signed else 1031) if target == 'tls' else (1042 if signed else 1025)
                self.assertEqual(rows[address][:2], (kind, target))
        obj = self.obj(references(False, entry=True) + references(True) + DEFINITIONS)
        result = self.tool([reference_lld('ld.lld'), '-shared', obj, '-o', self.root / 'reference'])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'both AUTH and non-AUTH', result.stderr)
        self.check_slots(self.link([obj], ['-shared']), ('data', 'func', 'tls'), shared=True)

    def test_static_undefined_weak_remains_null_in_both_slots(self):
        source = references(False, ('data', 'func'), True) + references(True, ('data', 'func'))
        source += '.weak data,func\n.type func,@function\n.type data,@object\n'
        for big in [False, True]:
            image = elf(self.link([self.obj(source, big)], ['-static']))
            rows = relocations(image)
            for target in ['data', 'func']:
                places = [slot(image, ('a_' if signed else 'p_') + target, signed=signed)
                          for signed in [False, True]]
                self.assertNotEqual(*places)
                for address in places:
                    self.assertEqual(word(image, address), 0)
                    self.assertNotIn(address, rows, 'a null weak pointer must remain unsigned')

    def runtime(self, objects, big, flags=(), cache=False):
        script = self.root / 'runtime.t'
        script.write_text(RUNTIME_SCRIPT)
        output = self.link(objects, ['-shared', '-Bsymbolic', '-e', '_start', '--no-dynamic-linker', '-T', script, *flags], cache=cache)
        emulator = 'qemu-aarch64_be-static' if big else 'qemu-aarch64-static'
        result = self.tool([emulator, '-cpu', 'max', output])
        self.assertEqual(result.returncode, 0, (big, flags, result.returncode, result.stderr))
        return output

    def test_real_pac_pointer_identity_ifunc_and_tls(self):
        source = (Path(__file__).parent / 'fixtures/aarch64-pauth-mixed-runtime.s').read_text()
        for big in [False, True]:
            obj = self.obj(source, big)
            for packed in [False, True]:
                for threads in [1, 4]:
                    flags = [f'--threads={threads}'] + (['--pack-dyn-relocs=relr'] if packed else [])
                    with self.subTest(big=big, packed=packed, threads=threads):
                        output = self.runtime([obj], big, flags)
                        if packed:
                            image = elf(output)
                            for name in ['.relr.dyn', '.relr.auth.dyn']:
                                self.assertGreater(len(image['sections'][name][1]), 0)

    def test_ifunc_aliases_share_the_canonical_pointer(self):
        original = (Path(__file__).parent / 'fixtures/aarch64-pauth-mixed-runtime.s').read_text()
        for global_alias in [False, True]:
            for ordinary_alias in [False, True]:
                source = original
                prefix = 'got' if ordinary_alias else 'got_auth'
                source = source.replace(f':{prefix}:choose', f':{prefix}:choose_alias')
                source = source.replace(f':{prefix}_lo12:choose', f':{prefix}_lo12:choose_alias')
                source += ('\n.globl choose_alias\n' if global_alias else '\n')
                source += '.set choose_alias,choose\n'
                for big in [False, True]:
                    with self.subTest(global_alias=global_alias, ordinary_alias=ordinary_alias, big=big):
                        self.runtime([self.obj(source, big)], big, ['--pack-dyn-relocs=relr'])

    def test_linker_defined_function_aliases_keep_pointer_identity_and_key(self):
        original = (Path(__file__).parent / 'fixtures/aarch64-pauth-mixed-runtime.s').read_text()
        for target in ['target', 'choose']:
            for ordinary_alias in [False, True]:
                prefix = 'got' if ordinary_alias else 'got_auth'
                source = original.replace(f':{prefix}:{target}', f':{prefix}:script_alias')
                source = source.replace(f':{prefix}_lo12:{target}', f':{prefix}_lo12:script_alias')
                source += '\n.globl script_alias\n.hidden script_alias\n'
                for big in [False, True]:
                    with self.subTest(target=target, ordinary_alias=ordinary_alias, big=big):
                        self.runtime([self.obj(source, big)], big,
                                     ['--pack-dyn-relocs=relr', f'--defsym=script_alias={target}'])

    def test_cross_file_ifunc_aliases_in_both_input_orders(self):
        original = (Path(__file__).parent / 'fixtures/aarch64-pauth-mixed-runtime.s').read_text()
        cut = original.index('.globl target')
        definitions = '.arch armv8.3-a\n.text\n' + original[cut:]
        definitions += '\n.globl choose_alias\n.set choose_alias,choose\n'
        for name in ['plain_tls_resolver', 'auth_tls_resolver', 'resolver_runs', 'auth_weak_pointer']:
            definitions += f'.globl {name}\n.hidden {name}\n'
        for ordinary_alias in [False, True]:
            prefix = 'got' if ordinary_alias else 'got_auth'
            source = original[:cut].replace(f':{prefix}:choose', f':{prefix}:choose_alias')
            source = source.replace(f':{prefix}_lo12:choose', f':{prefix}_lo12:choose_alias')
            source += '\n.weak cache_weak\n.hidden cache_weak\n'
            for big in [False, True]:
                objects = [self.obj(source, big, 'refs'), self.obj(definitions, big, 'defs')]
                for reverse in [False, True]:
                    with self.subTest(ordinary_alias=ordinary_alias, big=big, reverse=reverse):
                        inputs = list(reversed(objects)) if reverse else objects
                        self.runtime(inputs, big, ['--pack-dyn-relocs=relr'])

    def test_cached_instruction_reuse_after_slot_contribution_edits(self):
        source = (Path(__file__).parent / 'fixtures/aarch64-pauth-mixed-runtime.s').read_text()
        source = source.replace('weak_done:\n mov x0,#0',
                                'weak_done:\n bl auth_probe\n cbnz x0,fail\n mov x0,#0')
        source += '''\n.section .text.start,"ax",@progbits
.globl probe_func
.hidden probe_func
.type probe_func,@function
probe_func: mov x0,#42
ret
.data
.globl probe_data
.hidden probe_data
probe_data:.quad 1234
.section .tdata,"awT",@progbits
.p2align 3
.globl probe_tls
.hidden probe_tls
.type probe_tls,@tls_object
probe_tls:.word 77
'''
        probe = '''.arch armv8.3-a
.section .text.auth_probe,"ax",@progbits
.globl auth_probe
.hidden auth_probe
auth_probe: str x30,[sp,#-16]!
'''
        probe += reference('probe_data_ref', 'probe_data', True)
        probe += 'ldr x0,[x9]\nautda x0,x9\nldr x0,[x0]\ncmp x0,#1234\nb.ne bad\n'
        probe += reference('probe_func_ref', 'probe_func', True)
        probe += 'ldr x0,[x9]\nautia x0,x9\nblr x0\ncmp x0,#42\nb.ne bad\n'
        probe += reference('probe_tls_ref', 'probe_tls', True, True)
        probe += '''blraa x1,x0
mrs x1,tpidr_el0
ldr w0,[x1,x0]
cmp w0,#77
b.ne bad
mov x0,#0
b done
bad: mov x0,#1
done: ldr x30,[sp],#16
ret
'''
        for big in [False, True]:
            main = self.obj(source, big, 'main')
            obj = self.obj(probe, big, 'stable')
            stable_bytes = obj.read_bytes()
            layouts, fixed = set(), None
            for count in [0, 12, 3, 0]:
                extra = '.arch armv8.3-a\n.text\n'
                for i in range(count):
                    extra += reference(f'extra{i}', f'value{i}', bool(i & 1))
                    extra += f'.data\n.hidden value{i}\n.globl value{i}\nvalue{i}:.quad {i}\n.text\n'
                if count:
                    extra += reference('extra_plain', 'cache_auth_only')
                    extra += reference('extra_auth', 'cache_plain_only', True)
                    extra += '.data\n.globl cache_weak\n.hidden cache_weak\ncache_weak:.quad 55\n'
                contribution = self.obj(extra, big, 'contribution')
                flags = ['--incremental', '--stats', '--pack-dyn-relocs=relr']
                previous = None
                for _ in range(2):
                    output = self.runtime([main, contribution, obj], big, flags, cache=True)
                    data = output.read_bytes()
                    if previous is not None:
                        self.assertEqual(data, previous)
                    previous = data
                image = elf(output)
                names, _ = symbol_tables(image)
                # The stable input's place and target values do not change;
                # only the new AuthAddr/AuthTlsDesc slot dependencies do.
                values = tuple(names[name] for name in ['auth_probe', 'probe_data', 'probe_func', 'probe_tls'])
                if fixed is not None:
                    self.assertEqual(values, fixed)
                fixed = values
                layouts.add(tuple(slot(image, label, tls, True) for label, tls in
                                  [('probe_data_ref', False), ('probe_func_ref', False), ('probe_tls_ref', True)]))
                fresh = self.runtime([main, contribution, obj], big, flags)
                self.assertEqual(previous, fresh.read_bytes(), (big, count, 'stale cached relocation'))
                self.assertEqual(obj.read_bytes(), stable_bytes)
            self.assertGreaterEqual(len(layouts), 3, 'exercise changed AUTH slot offsets')
            self.assertTrue(any(p.stat().st_size for p in self.root.glob('cache*') if p.is_file()),
                            'cache test must populate the cache')
            self.assertRegex((self.root / 'link.log').read_text(),
                             r'incremental elf-relocations: reused [1-9][0-9]* groups',
                             'exercise patched ARM instruction reuse, not only full/null links')


if __name__ == '__main__':
    unittest.main()
