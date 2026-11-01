#!/usr/bin/env python3
"""Frozen current fifth-open group: independent generated reference matrices."""
import importlib.util
import os
import platform
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

BINARY = str(Path(sys.argv.pop(1)).resolve())

def record_route(args, result):
    log = os.environ.get('BALD_CURRENT_FIFTH_ROUTES')
    if log and Path(args[0]).resolve() == Path(BINARY):
        import json
        stderr = result.stderr.decode(errors='replace') if isinstance(result.stderr, bytes) else result.stderr
        with open(log, 'a') as stream:
            stream.write(json.dumps({'args': list(map(str, args)), 'status': result.returncode,
                                     'stderr': stderr})+'\n')

def support(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    module = importlib.util.module_from_spec(spec)
    old = sys.argv
    sys.argv = [file, BINARY]
    try:
        spec.loader.exec_module(module)
    finally:
        sys.argv = old
    return module

pe = support('current_pe_support', 'test-pe-coff-edges.py')
macho = support('current_macho_support', 'test-macho-link-followup.py')
from reference_lld import reference_lld
from correctness_elf_support import Elf

def selector_shape(path):
    image = macho.Image(path)
    methods = image.sections.get(('__TEXT', '__objc_methname'))
    strings = b'' if methods is None else image.data[methods[2]:methods[2]+methods[1]]
    stubs = image.sections.get(('__TEXT', '__objc_stubs'))
    return set(strings.rstrip(b'\0').split(b'\0')), stubs[1] if stubs else 0

def dispatcher_body(arch, value):
    return f'mov w0, #{value}\nret' if arch == 'arm64' else f'movl ${value}, %eax\nret'


def defined_address(image, name):
    at = 32
    for _ in range(struct.unpack_from('<I', image.data, 16)[0]):
        command, size = struct.unpack_from('<II', image.data, at)
        if command == 2:
            symbols, count, strings = struct.unpack_from('<III', image.data, at+8)
            for index in range(count):
                offset, kind, section, desc, value = struct.unpack_from('<IBBHQ', image.data, symbols+index*16)
                start = strings+offset; end = image.data.index(0, start)
                if not kind & 0xe0 and image.data[start:end].decode() == name:
                    return value if kind & 0x0e == 0x0e and section and any(base <= value < base+length for base, length, _ in image.sections.values()) else None
        at += size
    return None

def symbol_body(image, name):
    address = defined_address(image, name)
    if address is None: return None
    width = 8 if struct.unpack_from('<I', image.data, 4)[0] == 0x100000c else 6
    for base, size, offset in image.sections.values():
        if base <= address and address+width <= base+size:
            return image.data[offset+address-base:offset+address-base+width]
    raise AssertionError((name, address, image.sections))

def binding_program(test, path, symbol):
    image = macho.Image(path)
    bindings = []
    for option in ['--bind', '--weak-bind']:
        result = test.tool('llvm-objdump', '--macho', option, path)
        test.assertEqual(result.returncode, 0, result.stderr)
        for line in result.stdout.splitlines():
            if symbol not in line.split(): continue
            words = line.split()
            if len(words) > 2 and words[2].startswith('0x'):
                base = image.sections[words[0], words[1]][0]
                words = words[1:2] + [str(int(words[2], 16)-base)] + words[3:]
            bindings.append((option, tuple(words)))
    return tuple(sorted(bindings))


def dispatcher_reference(test, arch, inputs, flags, native=True):
    path = test.link(arch, inputs, flags, reference=True)
    image = macho.Image(path)
    if native and defined_address(image, '_objc_msgSend') is None:
        # LLD 23 can discard the local dispatcher and publish its dead-section
        # tombstone in the symbol/GOT. Preserve export policy, and compare with
        # the same reference input with GC disabled instead of copying that bug.
        test.assertIn('-dead_strip', flags)
        test.assertEqual(image.symbols.get('_objc_msgSend'), 0xf000000000000000)
        policy = os.environ.get('BALD_CURRENT_FIFTH_ORACLES')
        if policy:
            import json
            with open(policy, 'a') as stream:
                stream.write(json.dumps({'policy': 'lld-dispatcher-tombstone', 'arch': arch,
                                         'flags': list(map(str, flags)), 'value': '0xf000000000000000',
                                         'sections': {str(k): v for k, v in image.sections.items()}})+'\n')
        path = test.link(arch, inputs, [flag for flag in flags if flag != '-dead_strip'], reference=True)
        test.assertIsNotNone(defined_address(macho.Image(path), '_objc_msgSend'))
    return path


def selector_signature(test, path):
    image = macho.Image(path)
    dispatcher = defined_address(image, '_objc_msgSend')
    raw = image.symbols.get('_objc_msgSend', 0)
    bindings = binding_program(test, path, '_objc_msgSend')
    bound = any(len(row) > 1 and row[0] == '__got' and row[1] == '0' for _, row in bindings)
    slots = []
    for (segment, section), (address, size, offset) in image.sections.items():
        if section != '__got': continue
        for at in range(0, size, 8):
            value = struct.unpack_from('<Q', image.data, offset+at)[0]
            test.assertIn(value, [0, dispatcher, raw], (path, value, dispatcher))
            slots.append('bound' if at == 0 and bound else 'zero' if value == 0 else 'dispatcher')
    test.assertTrue(slots, path)
    # Incremental images reserve trailing GOT capacity; the dispatcher is
    # the only named slot in these fixtures. Compare its value and bindings.
    return selector_shape(path), tuple(slots[:1]), bindings, symbol_body(image, '_objc_msgSend')

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux reference toolchains')
class Notes(unittest.TestCase):
    def test_f104_foreign_owner_order_and_property_recognition(self):
        import subprocess
        def run(args):
            r = subprocess.run(list(map(str, args)), capture_output=True, timeout=60,
                               env=dict(os.environ, BALD_CACHE='0'))
            record_route(args, r)
            self.assertEqual(r.returncode, 0, r.stderr.decode(errors='replace'))
            return r
        def note(owner, kind, payload, alignment):
            data = struct.pack('<III', len(owner), len(payload), kind) + owner
            data += bytes((-len(data)) % alignment)
            data += payload
            return data + bytes((-len(data)) % alignment)
        with tempfile.TemporaryDirectory(prefix='bald-f104-') as directory:
            root = Path(directory)
            for bits in [32, 64]:
                payload = struct.pack('<III', 0xc0000002, 4, 3) + (bytes(4) if bits == 64 else b'')
                gnu = note(b'GNU\0', 5, payload, bits//8)
                for size in range(9):
                    foreign = note(b'X' * size, 5, payload, bits//8)
                    for reverse in [False, True]:
                        data = gnu + foreign if reverse else foreign + gnu
                        (root/'notes').write_bytes(data)
                        (root/'input.s').write_text('.text\n.globl _start\n_start: ret\n.section .note.gnu.property,"a",@note\n.p2align '+('3' if bits == 64 else '2')+'\n.incbin "'+str(root/'notes')+'"\n')
                        run(['clang', '-m'+str(bits), '-c', root/'input.s', '-o', root/'input.o'])
                        for driver in [BINARY, 'ld', *([reference_lld('ld.lld')] if bits == 32 or len(foreign)%8 == 0 else [])]:
                            out = root/'out'
                            run([driver, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', root/'input.o', '-o', out])
                            # The property output is canonical and must not contain the foreign payload.
                            elf = Elf(out)
                            self.assertIn('.note.gnu.property', elf.sections, (bits, size, reverse, str(driver)))
                            output = elf.section_bytes(elf.sections['.note.gnu.property'])
                            notes = []; offset = 0
                            while offset+12 <= len(output):
                                namesz, descsz, kind = struct.unpack_from('<III', output, offset)
                                start = offset+12; desc = start+((namesz+3)&~3)
                                if output[start:start+namesz] == b'GNU\0' and kind == 5:
                                    notes.append(output[desc:desc+descsz])
                                offset = desc+((descsz+3)&~3)
                            self.assertEqual(notes, [payload], (bits, size, reverse, driver))

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux reference toolchains')
class MachoCases(macho.Followup):
    def tool(self, *args, cache=False):
        result = super().tool(*args, cache=cache)
        record_route(args, result)
        return result

    def test_f96_dispatcher_winners_and_explicit_selector_definitions(self):
        for arch in macho.ARCHES:
            branch = 'bl' if arch == 'arm64' else 'callq'
            caller = self.cc(arch, '.text\n.globl _func\n_func:\n'+
                             ''.join(f'{branch} "_objc_msgSend${name}"\n' for name in ['first', 'second'])+
                             'ret\n.subsections_via_symbols\n')
            explicit = self.cc(arch, '.text\n.globl "_objc_msgSend$first"\n"_objc_msgSend$first":ret\n.subsections_via_symbols\n')
            strong = self.cc(arch, '.text\n.globl _objc_msgSend\n_objc_msgSend:'+dispatcher_body(arch, 11)+'\n.subsections_via_symbols\n')
            weak = self.cc(arch, '.text\n.globl _objc_msgSend\n.weak_definition _objc_msgSend\n_objc_msgSend:'+dispatcher_body(arch, 22)+'\n.subsections_via_symbols\n')
            alias = self.cc(arch, '.text\n.globl _implementation\n_implementation:'+dispatcher_body(arch, 33)+'\n.subsections_via_symbols\n')
            dylib = self.stub(arch, 'dispatcher', 'exports:\n  - targets: [ '+arch+'-macos ]\n    symbols: [ _objc_msgSend ]\n')
            archive = self.directory/'dispatcher.a'
            archive.unlink(missing_ok=True)
            self.assertEqual(self.tool('llvm-ar', 'rcs', archive, strong).returncode, 0)
            for provider, aliasflags in [([strong], []), ([weak], []), ([archive], []), ([weak, strong], []),
                                         ([alias], ['-alias', '_implementation', '_objc_msgSend']),
                                         ([dylib], []), ([strong], [])]:
                for override in [[], [explicit]]:
                    for gc in [[], ['-dead_strip', '-exported_symbol', '_func']]:
                        inputs = [caller, *provider, *override]
                        flags = [*aliasflags, *gc]
                        # LLD 23 crashes serializing an archive-provided dispatcher
                        # here. Use the identical direct member as the reference oracle.
                        ref_inputs = [caller, *([strong] if provider == [archive] else provider), *override]
                        ref = dispatcher_reference(self, arch, ref_inputs, flags, native=provider != [dylib])
                        warm = self.link(arch, inputs, [*flags, '--stats'], cache=True)
                        fresh = self.link(arch, inputs, flags)
                        self.assertEqual(selector_signature(self, warm), selector_signature(self, ref), (arch, provider, override, gc))
                        self.assertEqual(selector_signature(self, warm), selector_signature(self, fresh))
                        if aliasflags:
                            for linked in [warm, ref, fresh]:
                                symbols = macho.Image(linked).symbols
                                self.assertEqual(symbols['_objc_msgSend'], symbols['_implementation'])
                        if override:
                            image = macho.Image(warm)
                            self.assertEqual(image.read(image.symbols['_objc_msgSend$first'], '<I' if arch=='arm64' else '<B'),
                                             0xd65f03c0 if arch=='arm64' else 0xc3)

        for arch in macho.ARCHES:
            branch = 'bl' if arch == 'arm64' else 'callq'
            caller = self.cc(arch, '.text\n.globl _func\n_func:'+branch+' "_objc_msgSend$edited"\nret\n.subsections_via_symbols\n')
            provider = self.directory/'edited-dispatcher.o'
            flags = ['-dead_strip', '-exported_symbol', '_func']
            for weak in [False, True, False]:
                current = self.cc(arch, '.text\n.globl _objc_msgSend\n'+('.weak_definition _objc_msgSend\n' if weak else '')+
                                  '_objc_msgSend:'+dispatcher_body(arch, 22 if weak else 11)+'\n.subsections_via_symbols\n')
                provider.write_bytes(current.read_bytes())
                inputs = [caller, provider]
                reference = dispatcher_reference(self, arch, inputs, flags)
                warm = self.link(arch, inputs, [*flags, '--stats'], cache=True)
                fresh = self.link(arch, inputs, flags)
                self.assertEqual(selector_signature(self, warm), selector_signature(self, reference))
                self.assertEqual(selector_signature(self, warm), selector_signature(self, fresh))

    def test_f98_metadata_activation_and_archive_order(self):
        for arch in macho.ARCHES:
            main = self.main(arch)
            for section, active in [('__TEXT,__swift5_types', True),
                                    ('__TEXT,__swift5_proto', True),
                                    ('__DATA,__objc_classlist', True),
                                    ('__DATA,__objc_catlist', True),
                                    ('__DATA,__objc_imageinfo', False),
                                    ('__TEXT,__objc_methname', False),
                                    ('__DATA,__cfstring', False)]:
                symbol = '_OBJC_CLASS_$_Fixture' if section == '__DATA,__objc_classlist' else '_selected'
                member = self.cc(arch, '.text\n.globl '+symbol+'\n'+symbol+':ret\n'+
                                 '.section '+section+'\n'+('.long 0' if section.startswith('__TEXT,') else '.quad 0')+
                                 '\n.data\n.quad '+('_dependent' if active else '_missing')+'\n')
                dependent = self.cc(arch, '.data\n.globl _dependent\n_dependent:.quad 42\n')
                archive = self.directory/'language.a'
                archive.unlink(missing_ok=True)
                result = self.tool('llvm-ar', 'rcs', archive, member, dependent)
                self.assertEqual(result.returncode, 0, result.stderr)
                for repeated in [False, True]:
                    objects = [main, archive, *([archive] if repeated else [])]
                    for flags in [[], ['-ObjC'], *([['-all_load'], ['-force_load', archive]] if active else [])]:
                        expected = active and bool(flags)
                        for reference in [True, False]:
                            path = self.link(arch, objects, flags, reference=reference)
                            symbols = macho.Image(path).symbols
                            self.assertEqual(symbol in symbols, expected, (arch, section, flags, reference))
                            self.assertEqual('_dependent' in symbols, expected)
                        path = self.link(arch, objects, [*flags, '--stats'], cache=True)
                        self.assertEqual(symbol in macho.Image(path).symbols, expected)

        for arch in macho.ARCHES:
            caller = self.cc(arch, '.data\n.globl _pointer\n_pointer:.quad _provider\n')
            dylib = self.stub(arch, 'provider', 'exports:\n  - targets: [ '+arch+'-macos ]\n    symbols: [ _provider ]\n')
            for weak in [False, True]:
                member = self.cc(arch, '.text\n.globl _provider\n'+('.weak_definition _provider\n' if weak else '')+
                                 '_provider:'+dispatcher_body(arch, 44 if weak else 55)+'\n.section __TEXT,__swift5_types\n.long 0\n')
                archive = self.directory/'providers.a'; archive.unlink(missing_ok=True)
                self.assertEqual(self.tool('llvm-ar', 'rcs', archive, member).returncode, 0)
                alias = self.directory/'providers-alias.a'; alias.unlink(missing_ok=True); alias.symlink_to(archive)
                for ordered in [[dylib, archive], [archive, dylib]]:
                    for mode in [[], ['-ObjC'], ['-all_load'], ['-force_load', alias]]:
                        inputs = [caller, *ordered, alias]
                        expected = self.directory/'provider-reference.dylib'
                        common = ['-arch', arch, '-dylib', '-platform_version', 'macos', '11', '11', '-no_deduplicate', *mode, *inputs]
                        reference_result = self.tool(macho.LLD, *common, '-o', expected)
                        if reference_result.returncode:
                            self.assertIn('duplicate symbol', reference_result.stderr)
                            candidate_result = self.tool(BINARY, '--no-fork', *common, '-o', self.directory/'provider-rejected.dylib')
                            self.assertNotEqual(candidate_result.returncode, 0)
                            self.assertIn('duplicate symbol', candidate_result.stderr)
                            continue
                        actual = self.link(arch, inputs, [*mode, '--stats'], cache=True)
                        fresh = self.link(arch, inputs, mode)
                        def signature(path):
                            image = macho.Image(path)
                            address = defined_address(image, '_provider')
                            pointer = image.read(image.symbols['_pointer'], '<Q')
                            self.assertIn(pointer, [0, address], (path, pointer, address))
                            return (address is not None, pointer != 0,
                                    symbol_body(image, '_provider'), binding_program(self, path, '_provider'))
                        self.assertEqual(signature(actual), signature(expected), (arch, weak, ordered, mode))
                        self.assertEqual(signature(actual), signature(fresh))

        # Native language metadata activates IR and a transitive autolinked
        # library in the same closure; an unreferenced IR member stays lazy.
        library = Path(self.tool('llvm-config', '--libdir').stdout.strip())/'libLTO.so'
        self.assertTrue(library.is_file())
        for arch in macho.ARCHES:
            source = self.directory/'bitcode.c'
            source.write_text('int bitcode_anchor(void) { return 42; }\n')
            bc = source.with_suffix('.bc')
            self.assertEqual(self.tool('clang', '-target', arch+'-apple-macos11',
                                       '-emit-llvm', '-c', source, '-o', bc).returncode, 0)
            dependency = self.cc(arch, '.data\n.globl _transitive\n_transitive:.quad 42\n')
            transitive = self.directory/'libtransitive.a'
            transitive.unlink(missing_ok=True)
            self.assertEqual(self.tool('llvm-ar', 'rcs', transitive, dependency).returncode, 0)
            native = self.cc(arch, '.text\n.globl _OBJC_CLASS_$_Mixed\n_OBJC_CLASS_$_Mixed:ret\n'
                             '.section __DATA,__objc_classlist,regular,no_dead_strip\n.quad _OBJC_CLASS_$_Mixed\n'
                             '.data\n.quad _bitcode_anchor,_transitive\n.linker_option "-ltransitive"\n')
            archive = self.directory/'mixed.a'
            archive.unlink(missing_ok=True)
            self.assertEqual(self.tool('llvm-ar', 'rcs', archive, native, bc).returncode, 0)
            for mode in [['-ObjC'], ['-all_load'], ['-force_load', archive]]:
                flags = [*mode, '-L'+str(self.directory), '-lto_library', library]
                inputs = [self.main(arch), archive]
                for reference in [True, False]:
                    path = self.link(arch, inputs, flags, reference=reference)
                    symbols = macho.Image(path).symbols
                    for name in ['_OBJC_CLASS_$_Mixed', '_bitcode_anchor', '_transitive']:
                        self.assertIn(name, symbols)
                path = self.link(arch, inputs, [*flags, '--stats'], cache=True)
                for name in ['_OBJC_CLASS_$_Mixed', '_bitcode_anchor', '_transitive']:
                    self.assertIn(name, macho.Image(path).symbols)

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux reference toolchains')
class IcfMasks(unittest.TestCase):
    def test_f106_instruction_pair_identity_and_neighboring_bytes(self):
        import subprocess
        def run(args):
            result = subprocess.run(list(map(str, args)), capture_output=True,
                                    env=dict(os.environ, BALD_CACHE='0'), timeout=90)
            record_route(args, result)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            return result
        # Each pair differs in an opcode/register/condition bit outside the
        # relocation's immediate. An identical twin must still fold.
        cases = [
            ('armv7-linux-gnueabi', '.syntax unified\n.arm\n', 'beq target', 'bne target', 'bx lr'),
            ('armv7-linux-gnueabi', '.syntax unified\n.arm\n', 'movw r0, :lower16:target', 'movw r1, :lower16:target', 'bx lr'),
            ('aarch64-linux-gnu', '', 'adrp x0, target', 'adrp x1, target', 'ret'),
            ('aarch64-linux-gnu', '', 'b.eq target', 'b.ne target', 'ret'),
            ('x86_64-linux-gnu', '', 'movq $target, %rax', 'movq $target, %rbx', 'ret'),
            ('powerpc-linux-gnu', '', 'lis 3, target@ha', 'lis 4, target@ha', 'blr'),
            ('powerpc64le-linux-gnu', '', 'lis 3, target@ha', 'lis 4, target@ha', 'blr'),
            ('riscv64-linux-gnu', '.option norvc\n.option norelax\n', 'lui a0, %hi(target)', 'lui a1, %hi(target)', 'ret'),
            ('riscv32-linux-gnu', '.option norvc\n.option norelax\n', 'lui a0, %hi(target)', 'lui a1, %hi(target)', 'ret'),
            ('loongarch64-linux-gnu', '', 'lu12i.w $a0, %abs_hi20(target)', 'lu12i.w $a1, %abs_hi20(target)', 'jirl $zero, $ra, 0'),
            ('s390x-linux-gnu', '', 'larl %r2, target', 'larl %r3, target', 'br %r14'),
            ('sparcv9-linux-gnu', '', 'sethi %hi(target), %o0', 'sethi %hi(target), %o1', 'retl\nnop'),
            ('armv7-linux-gnueabi', '.syntax unified\n.thumb\n', 'movw r0, :lower16:target', 'movw r1, :lower16:target', 'bx lr'),
            ('armebv7-linux-gnueabi', '.syntax unified\n.thumb\n', 'movw r0, :lower16:target', 'movw r1, :lower16:target', 'bx lr'),
            ('armv7-linux-gnueabi', '.syntax unified\n.thumb\n', 'beq.w target', 'bne.w target', 'bx lr'),
            ('armebv7-linux-gnueabi', '.syntax unified\n.thumb\n', 'beq.w target', 'bne.w target', 'bx lr'),
        ]
        with tempfile.TemporaryDirectory(prefix='bald-f106-') as directory:
            root = Path(directory)
            for index, (target, preamble, first, second, ret) in enumerate(cases):
                for neighbor in [0, 0x7f]:
                    text = preamble
                    thumb = '.thumb_func\n' if '.thumb\n' in preamble else ''
                    # LLVM's Thumb conditional branch assembler rejects a symbol+constant;
                    # Thumb MOVW cases carry the nonzero-addend controls instead.
                    addend = first if thumb and first.startswith('b') else first.replace('target', 'target+4')
                    for name, instruction in [('first', first), ('different', second), ('twin', first), ('neighbor', first), ('other_target', first.replace('target', 'target2')), ('other_addend', addend)]:
                        text += f'.section .text.{name},"ax",%progbits\n.p2align 2\n.globl {name}\n.type {name},%function\n{thumb}{name}:\n{instruction}\n{ret}\n.byte {neighbor ^ 0x7f if name == 'neighbor' else neighbor}\n'
                    text += '.section .text.target,"ax",%progbits\n.p2align 2\n.globl target\n.type target,%function\n'+thumb+'target:\n'+ret+'\n'
                    text += '.section .text.target2,"ax",%progbits\n.p2align 2\n.globl target2\n.type target2,%function\n'+thumb+'target2:\n'+ret+'\n.byte 127\n'
                    width = 8 if any(arch in target for arch in ['64', 's390x', 'sparcv9']) else 4
                    text += '.data\n.globl pointers\npointers:'+('.quad' if width == 8 else '.long')+' first,different,twin,neighbor,other_target,other_addend\n'
                    if target == 'x86_64-linux-gnu':
                        text += '.section .text.start,"ax",@progbits\n.globl _start\n_start:\n'
                        text += 'call first\nmov $target,%rsi\ncmp %rsi,%rax\njne 1f\ncall twin\ncmp %rsi,%rax\njne 1f\nxor %ebx,%ebx\ncall different\ncmp %rsi,%rbx\njne 1f\nxor %edi,%edi\njmp 2f\n1:mov $1,%edi\n2:mov $60,%eax\nsyscall\n'
                    source = root/'pair.s'; source.write_text(text)
                    obj = root/'pair.o'
                    run(['clang', '-target', target, '-c', source, '-o', obj])
                    for mode in ['all', 'safe']:
                        for relax in [[], ['--no-relax']]:
                            results = []
                            for driver in [reference_lld('ld.lld'), BINARY]:
                                out = root/'out'
                                run([driver, '--icf='+mode, '-e', '_start' if target == 'x86_64-linux-gnu' else 'first', *(['-Ttext=0x200000'] if target.startswith('loongarch') else []), *(['--be8'] if target.startswith('armeb') else []), *relax, obj, '-o', out])
                                run(['llvm-objdump', '-d', out])
                                if target == 'x86_64-linux-gnu': run([out])
                                elf = Elf(out); symbols = elf.symbols()
                                values = struct.unpack(elf.endian+('QQQQQQ' if width == 8 else 'IIIIII'), elf.bytes_at(symbols['pointers'][0], 6*width))
                                self.assertNotEqual(values[0], values[1], (index, mode, relax, driver))
                                if mode == 'all': self.assertEqual(values[0], values[2], (index, driver))
                                self.assertNotEqual(values[0], values[3], (index, mode, relax, driver))
                                results.append([values[0] == values[i] for i in [2, 4, 5]])
                            self.assertEqual(results[0], results[1], (index, mode, relax))

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux reference toolchains')
class ScriptSort(unittest.TestCase):
    def test_f105_pattern_scope_sort_composition_and_warm_edits(self):
        import subprocess
        def run(args, env):
            result = subprocess.run(list(map(str, args)), capture_output=True, env=env, timeout=90)
            record_route(args, result)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            return result
        with tempfile.TemporaryDirectory(prefix='bald-f105-') as directory:
            root = Path(directory)
            env = dict(os.environ, BALD_CACHE='0')
            objects = []
            for file, definitions in [('a', [('z', 1, 0), ('a', 2, 3), ('m', 3, 2)]),
                                      ('b', [('z', 4, 2), ('a', 5, 0), ('m', 6, 3)])]:
                source = ''.join(f'.section .item.{name},"aw",@progbits\n.p2align {align}\n.globl marker_{file}_{name}\nmarker_{file}_{name}:.byte {value}\n'
                                 for name, value, align in definitions)
                path = root/(file+'.s'); path.write_text(source)
                obj = path.with_suffix('.o'); objects.append(obj)
                run(['clang', '-c', path, '-o', obj], env)
            patterns = [
                '*(SORT_BY_NAME(.item.*))',
                '*(SORT_BY_ALIGNMENT(.item.*))',
                '*(SORT_BY_NAME(SORT_BY_ALIGNMENT(.item.*)))',
                '*(SORT_BY_ALIGNMENT(SORT_BY_NAME(.item.*)))',
                '*(SORT_NONE(.item.z) SORT_BY_NAME(.item.*))',
                '*(SORT_BY_ALIGNMENT(.item.z) SORT_BY_NAME(.item.*))',
                '*(SORT_BY_NAME(EXCLUDE_FILE (*b.o) .item.*)) *(.item.*)',
                '*a.o(SORT_BY_NAME(.item.*)) *b.o(SORT_BY_ALIGNMENT(.item.*))',
            ]
            (root/'ld').symlink_to(BINARY)
            (root/'ld.lld').symlink_to(BINARY)
            for generation, pattern in enumerate(patterns + patterns[:1]):
                script = root/'script.ld'
                script.write_text('SECTIONS { . = 0x400000; .out : { '+pattern+' } }')
                for default in [[], ['--sort-section=name'], ['--sort-section=alignment']]:
                    # Reference frontends agree on the actual sorted contribution bytes.
                    reference = []
                    reference_symbols = []
                    for driver in ['ld', reference_lld('ld.lld')]:
                        out = root/'reference'
                        run([driver, '-T', script, *default, *objects, '-o', out], env)
                        elf = Elf(out); reference.append(elf.section_bytes(elf.sections['.out']))
                        reference_symbols.append({name: (value[0]-elf.sections['.out'][3], value[2], value[3], value[5]) for name, value in elf.symbols().items() if name.startswith('marker_')})
                    for personality, threads in [(p, t) for p in [0, 1] for t in [1, 4]]:
                        out = root/('warm-'+str(personality)+'-'+str(threads)+'-'+str(len(default) and default[0]))
                        driver = root/('ld' if personality == 0 else 'ld.lld')
                        result = run([driver, '--no-fork', '--stats', '--incremental',
                                      '--threads='+str(threads), '-T', script, *default,
                                      *objects, '-o', out], dict(env, BALD_CACHE=str(root/'cache')))
                        elf = Elf(out); actual = elf.section_bytes(elf.sections['.out'])
                        self.assertEqual(actual, reference[personality], (generation, pattern, default, personality, result.stderr))
                        actual_symbols = {name: (value[0]-elf.sections['.out'][3], value[2], value[3], value[5]) for name, value in elf.symbols().items() if name.startswith('marker_')}
                        self.assertEqual(actual_symbols, reference_symbols[personality])
                        fresh = root/'fresh'
                        run([driver, '--no-fork', '-T', script, *default, *objects, '-o', fresh], env)
                        elf = Elf(fresh); self.assertEqual(actual, elf.section_bytes(elf.sections['.out']))

            # Exercise a large bucket and two partial-link stages. LLD's
            # pattern partition is transitive and uses stable O(n log n) sort.
            source = root/'large.s'
            source.write_text(''.join(f'.section .item.{i:05d},"aw",@progbits\n.long {i}\n' for i in range(3000)))
            obj = root/'large.o'; run(['clang', '-c', source, '-o', obj], env)
            script = root/'large.ld'
            script.write_text('SECTIONS { .out : { *(SORT_BY_NAME(.item.02*) SORT_BY_NAME(.item.*)) } }')
            for reference, candidate in [('ld', root/'ld'), (reference_lld('ld.lld'), root/'ld.lld')]:
                expected = root/'large-ref'
                run([reference, '-T', script, obj, '-o', expected], env)
                elf = Elf(expected); expected_bytes = elf.section_bytes(elf.sections['.out'])
                for threads in [1, 4]:
                    partial = root/'large-partial.o'; final = root/'large-final.o'
                    run([candidate, '--threads='+str(threads), '-r', '-T', script, obj, '-o', partial], env)
                    run([candidate, '-r', partial, '-o', final], env)
                    elf = Elf(final)
                    self.assertEqual(elf.section_bytes(elf.sections['.out']), expected_bytes)

            # Preserve canonical debug names through actual legacy compression,
            # archive qualification and representation changes at stable paths.
            debug_objects = []
            for file, values in [('a', [('str', 65), ('line_str', 66)]), ('b', [('str', 67), ('line_str', 68)])]:
                source = root/('debug-'+file+'.s')
                source.write_text(''.join(f'.section .debug_{name},"MS",@progbits,1\n.globl debug_{file}_{name}\ndebug_{file}_{name}:.byte {value}\n.space 127\n' for name, value in values))
                plain = root/('plain-'+file+'.o')
                run(['clang', '-c', source, '-o', plain], env)
                run(['objcopy', '--set-section-flags', '.debug_str=debug,readonly,contents', '--set-section-flags', '.debug_line_str=debug,readonly,contents', plain], env)
                debug_objects.append((plain, root/('debug-'+file+'.o')))
            canonical = root/'canonical'; canonical.mkdir()
            for plain, obj in debug_objects:
                (canonical/obj.name).write_bytes(plain.read_bytes())
            canonical_archive = canonical/'debug.a'
            run(['llvm-ar', 'rcs', canonical_archive, *[canonical/obj.name for _, obj in debug_objects]], env)
            for compression in [None, 'zlib', 'zlib-gnu', None]:
                compressed = compression is not None
                for plain, obj in debug_objects:
                    if compressed:
                        run(['objcopy', '--compress-debug-sections='+compression, plain, obj], env)
                        encoded = Elf(obj)
                        if compression == 'zlib-gnu':
                            self.assertTrue(any(name.startswith('.zdebug') for name in encoded.sections))
                        else:
                            self.assertTrue(any(h[2] & 0x800 for name, h in encoded.sections.items() if name.startswith('.debug_')))
                    else:
                        obj.write_bytes(plain.read_bytes())
                archive = root/'debug.a'; archive.unlink(missing_ok=True)
                run(['llvm-ar', 'rcs', archive, *[obj for _, obj in debug_objects]], env)
                for archived in [False, True]:
                    inputs = ['--whole-archive', archive, '--no-whole-archive'] if archived else [obj for _, obj in debug_objects]
                    for selected, pattern in enumerate(['*(SORT_NONE(.debug_str) SORT_BY_NAME(.debug_*))',
                                                        '*debug.a:debug-a.o(SORT_BY_NAME(.debug_*)) *(.debug_*)']):
                        script = root/'debug.ld'; script.write_text('SECTIONS { .out : { '+pattern+' } }')
                        for personality, reference in enumerate(['ld', reference_lld('ld.lld')]):
                            expected = root/'debug-reference'
                            run([reference, '-T', script, *inputs, '-o', expected], env)
                            expected = Elf(expected)
                            if compression == 'zlib-gnu' and personality == 1 and '.out' not in expected.sections:
                                # Pinned LLD leaves GNU legacy sections undecoded.
                                # Bald's existing extension uses the same canonical
                                # sorting policy as LLD with pre-decompressed inputs.
                                self.assertEqual(expected.section_bytes(expected.sections['.zdebug_str'])[:4], b'ZLIB')
                                canonical_inputs = ['--whole-archive', canonical_archive, '--no-whole-archive'] if archived else [canonical/obj.name for _, obj in debug_objects]
                                canonical_out = root/'canonical-reference'
                                run([reference, '-T', script, *canonical_inputs, '-o', canonical_out], env)
                                expected = Elf(canonical_out)
                            out = root/f'debug-warm-{archived}-{selected}-{personality}'
                            run([root/('ld' if personality == 0 else 'ld.lld'), '--no-fork', '--stats', '--incremental',
                                 '-T', script, *inputs, '-o', out], dict(env, BALD_CACHE=str(root/'cache')))
                            actual = Elf(out)
                            self.assertIn('.out', expected.sections, (compressed, archived, selected, personality, list(expected.sections)))
                            self.assertEqual(actual.section_bytes(actual.sections['.out']), expected.section_bytes(expected.sections['.out']))
                            self.assertEqual(actual.sections['.out'][1:3], expected.sections['.out'][1:3])
                            actual_symbols = {name: value[0]-actual.sections['.out'][3] for name, value in actual.symbols().items() if name.startswith('debug_')}
                            expected_symbols = {name: value[0]-expected.sections['.out'][3] for name, value in expected.symbols().items() if name.startswith('debug_')}
                            self.assertEqual(actual_symbols, expected_symbols)

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux reference toolchains')
class PeCases(pe.Edges):
    def tool(self, args, success=True):
        result = super().tool(args, success)
        record_route(args, result)
        return result

    def test_f99_multiple_import_owners_and_growing_tables(self):
        for arch in pe.ARCHES:
            width = 4 if arch == 'i686' else 8
            ptr = '.long' if width == 4 else '.quad'
            pre = '_' if width == 4 else ''
            for generation, names in enumerate([['api'], ['api', 'other'], ['other'], ['api']]):
                extra = '.data\n' + ''.join(f'{ptr} {pre}{name}\n' for name in names)
                entry = self.entry(arch, extra)
                libraries = [self.imp(pre+name, name+'.dll', arch) for name in names]
                inputs = [entry, self.traditional(arch=arch), *libraries]
                for merge in [[], ['/merge:.idata=.text']]:
                    expected = self.link('imports-ref', [entry, *libraries], *merge, binary=reference_lld('lld-link'))
                    self.env['BALD_CACHE'] = str(self.root/'cache')
                    image = self.link('imports-warm', inputs, '/incremental', '--stats', *merge)
                    def walk(image):
                        result = {}
                        for ilt, name, iat in image.imports():
                            def string(rva):
                                start = image.at(rva)
                                return image.data[start:image.data.index(0, start)]
                            dll = string(name)
                            self.assertNotIn(dll, result)
                            self.assertEqual(ilt % width, 0)
                            self.assertEqual(iat % width, 0)
                            imports = []
                            for i in range(32):
                                lookup = int.from_bytes(image.bytes(ilt+i*width, width), 'little')
                                address = int.from_bytes(image.bytes(iat+i*width, width), 'little')
                                self.assertEqual(lookup, address)
                                if not lookup:
                                    break
                                if lookup & (1 << (width*8-1)):
                                    imports.append(('ordinal', lookup & 0xffff))
                                else:
                                    self.assertEqual(lookup % 2, 0)
                                    imports.append(('name', string(lookup+2)))
                            else:
                                self.fail('unterminated import thunks')
                            result[dll] = imports
                        return result
                    expected_imports = walk(expected)
                    expected_imports[b'old.dll'] = [('ordinal', 1)]
                    self.assertEqual(walk(image), expected_imports, (arch, generation, self.link_log))
                    self.env['BALD_CACHE'] = '0'
                    self.assertEqual(walk(image), walk(self.link('imports-fresh', inputs, *merge)))

    def test_f100_zero_ranges_survive_merge_alignment_and_retained_growth(self):
        for arch in pe.ARCHES:
            width = 4 if arch == 'i686' else 8
            ptr = '.long' if width == 4 else '.quad'
            for size in [8, 129, 1, 4097, 8]:
                for common in [False, True]:
                    storage = (f'.comm zero,{size},5\n' if common else
                               f'.bss\n.p2align 5\n.globl zero\nzero:.space {size}\n')
                    entry = self.entry(arch, f'.data\n{ptr} zero\n'+storage)
                    for flags in [['/merge:.bss=.text'], ['/merge:.bss=.extra', '/merge:.extra=.text']]:
                        expected = self.link('zero-ref', [entry], *flags, binary=reference_lld('lld-link'))
                        self.env['BALD_CACHE'] = str(self.root/'cache')
                        image = self.link('zero-warm', [entry], '/incremental', '--stats', *flags)
                        self.env['BALD_CACHE'] = '0'
                        fresh = self.link('zero-fresh', [entry], *flags)
                        for linked in [expected, image, fresh]:
                            address = int.from_bytes(linked.section(b'.data')[:width], 'little')-linked.base
                            self.assertEqual(address % 32, 0)
                            for _, start, virtual, raw, offset in linked.sections.values():
                                if start <= address < start+virtual:
                                    within = address-start
                                    stored = max(0, min(size, raw-within))
                                    contents = linked.data[offset+within:offset+within+stored] + bytes(size-stored)
                                    self.assertEqual(contents, bytes(size), (arch, size, common, flags))
                                    break
                            else:
                                self.fail('zero storage is not mapped')
                            self.assertEqual(linked.bytes(linked.entry, 4 if arch == 'aarch64' else 1),
                                             bytes.fromhex('c0035fd6') if arch == 'aarch64' else b'\xc3')

        for arch in pe.ARCHES:
            self.check_debug_path(arch)

    def test_f101_source_lists_checksums_and_line_references_after_edits(self):
        import re
        for arch in pe.ARCHES:
            objects = [self.root/'one.obj', self.root/'two.obj']
            sequences = [('shared.h', 'shared.h', False), ('renamed.h', 'shared.h', False),
                         ('renamed.h', None, False), (None, None, True),
                         ('shared.h', 'shared.h', True)]
            for step, (first, second, reverse) in enumerate(sequences):
                for header in {'shared.h', 'renamed.h'}:
                    (self.root/header).write_text('static int helper(void) { return '+str(step+42)+'; }\n')
                for i, header in enumerate([first, second]):
                    if step == 3 and i == 1:
                        assembly = self.root/'two-no-debug.s'
                        assembly.write_text('.data\n.globl anonymous\nanonymous:.long 42\n')
                        self.tool(['clang', '-target', arch+'-windows-msvc', '-c', assembly, '-o', objects[i]])
                        continue
                    path = self.root/(('renamed-one.c' if step == 2 else 'one.c') if i == 0 else 'two.c')
                    function = 'entry' if i == 0 else 'other'
                    source = ('#include "'+header+'"\n') if header else ''
                    source += 'int '+function+'(void) { return '+('helper()' if header else str(step))+'; }\n'
                    path.write_text(source)
                    self.tool(['clang', '-target', arch+'-windows-msvc', '-g', '-gcodeview',
                               '-O0', '-c', path, '-o', objects[i]])
                inputs = list(reversed(objects)) if reverse else objects
                def decode(name, binary, incremental):
                    self.link(name, inputs, '/debug:full', '/opt:noref,noicf', '/pdb:'+name+'.pdb',
                              *(['/incremental', '--stats'] if incremental else []), binary=binary)
                    dump = self.tool(['llvm-pdbutil', 'dump', '--files', '--modules', '-l', name+'.pdb']).stdout
                    # Ignore addresses/stream numbers; preserve module ownership,
                    # file multiplicity, checksums and every reachable line-file identity.
                    mode = ''; module = None; files = {}; lines = {}; counts = {}
                    for line in dump.splitlines():
                        if line.strip() in ['Modules', 'Files', 'Lines']:
                            mode = line.strip(); continue
                        match = re.search(r'Mod \d+ \| `([^`]+)`', line)
                        if match:
                            module = Path(match[1]).name
                            if mode == 'Files': files[module] = []
                            if mode == 'Lines': lines[module] = []
                        if mode == 'Modules' and '# files:' in line:
                            counts[module] = int(re.search(r'# files: (\d+)', line)[1])
                        if mode == 'Files' and line.startswith('- '):
                            files[module].append(line[2:])
                        if mode == 'Lines' and '(MD5:' in line:
                            lines[module].append(line.strip())
                    for module, sources in files.items():
                        self.assertEqual(counts[module], len(sources), dump)
                        for identity in lines.get(module, []):
                            filename, checksum = identity.split(' (MD5: ')
                            self.assertIn('(MD5: '+checksum+' '+filename, sources, dump)
                    return files, lines
                expected = decode('pdb-ref', reference_lld('lld-link'), False)
                self.env['BALD_CACHE'] = str(self.root/'cache')
                warm = decode('pdb-warm', BINARY, True)
                self.env['BALD_CACHE'] = '0'
                fresh = decode('pdb-fresh', BINARY, False)
                self.assertEqual(warm, expected, (arch, step))
                self.assertEqual(warm, fresh, (arch, step))

    def check_debug_path(self, arch):
        entry = self.entry(arch)
        for suffix in ['short.pdb', '目录-'+('long-'*30)+'.pdb', 'short.pdb']:
            pdb = self.root/suffix
            flags = ['/debug:full', '/pdb:'+str(pdb), '/merge:.rdata=.text']
            for binary in [reference_lld('lld-link'), BINARY]:
                image = self.link('debug-path', [entry], *flags, binary=binary)
                rva, size = image.directory(6)
                self.assertEqual(size % 28, 0)
                codeviews = []
                for at in range(0, size, 28):
                    record = struct.unpack('<IIHHIIII', image.bytes(rva+at, 28))
                    if record[4] != 2: continue
                    count, address, offset = record[5:]
                    payload = image.bytes(address, count)
                    self.assertEqual(payload, image.data[offset:offset+count])
                    self.assertEqual(payload[:4], b'RSDS')
                    self.assertEqual(payload[24:], str(pdb).encode()+b'\0')
                    codeviews.append(payload)
                self.assertEqual(len(codeviews), 1)
                self.tool(['llvm-pdbutil', 'dump', '--summary', pdb])

    def manifest(self, image):
        data = image.data
        start = data.index(b'<?xml')
        end = data.index(b'</assembly>', start) + len(b'</assembly>')
        xml = ET.fromstring(data[start:end])
        ns = {'a': 'urn:schemas-microsoft-com:asm.v1'}
        return [tuple(sorted(item.attrib.items())) for item in xml.findall('a:dependency/a:dependentAssembly/a:assemblyIdentity', ns)]

    def test_f102_dependency_identity_channels_and_retained_edits(self):
        lld = reference_lld('lld-link')
        entry = self.entry()
        identities = [
            "type='win32' name='Example' version='1.0.0.0' processorArchitecture='*'",
            'type="win32" name="Example" version="1.0.0.0" processorArchitecture="*"',
            "type='win32'  name='Example' version='1.0.0.0' processorArchitecture='*'",
            "type='win32' name='Example' version='2.0.0.0' processorArchitecture='*'",
            "type='win32' name='Exämple' version='1.0.0.0' processorArchitecture='amd64'",
        ]
        for generation, deps in enumerate([identities[:1] * 3, identities[:3], identities,
                                           identities[3:], [], identities[:1]]):
            # Keep object paths fixed to exercise actual retained input replacement.
            directives = ' '.join('/manifestdependency:"'+dep.replace('\"', '\\\"')+'"' for dep in deps)
            # Byte directives avoid assembly quoting changing the dependency value.
            source = '.section .drectve,"yn"\n.byte '+','.join(str(b) for b in directives.encode())+'\n' if directives else '.text\n'
            obj = self.cc('dependencies', source)
            twin = self.cc('dependencies-twin', source)
            flags = ['/manifest:embed', *['/manifestdependency:'+dep for dep in deps[:2]]]
            expected = self.manifest(self.link('manifest-ref', [entry, obj, twin], *flags, binary=lld))
            self.env['BALD_CACHE'] = str(self.root/'cache')
            retained = self.link('manifest-warm', [entry, obj, twin], '/incremental', '--stats', *flags)
            warm = self.manifest(retained)
            self.assertEqual(warm, expected, (generation, self.link_log))
            self.env['BALD_CACHE'] = '0'
            fresh = self.manifest(self.link('manifest-fresh', [entry, obj, twin], *flags))
            self.assertEqual(warm, fresh)

        archive = self.root/'manifest-dependencies.lib'
        self.tool(['llvm-ar', 'rcs', archive, obj, twin])
        for whole in [False, True]:
            flags = ['/manifest:embed', *(['/wholearchive:'+str(archive)] if whole else [])]
            expected = self.manifest(self.link('manifest-archive-reference', [entry, archive], *flags, binary=lld))
            actual = self.manifest(self.link('manifest-archive-candidate', [entry, archive], *flags))
            self.assertEqual(actual, expected)
            self.assertEqual(len(actual), int(whole))
        for binary in [lld, BINARY]:
            image = self.link('manifest-disabled', [entry, obj, twin], '/manifest:no', binary=binary)
            self.assertNotIn(b'<?xml', image.data)

    def test_f103_load_config_root_extent_and_replacement(self):
        for arch in pe.ARCHES:
            good, wrong = ('__load_config_used', '_load_config_used') if arch == 'i686' else ('_load_config_used', '__load_config_used')
            entry = self.entry(arch)
            for generation, (name, size, extra) in enumerate([
                    (wrong, 4, ''), (good, 8, ''), (good, 16, ''),
                    (wrong, 8, ''), (good, 4, ''), (good, 8, f'.globl {wrong}\n{wrong}:.long 4\n')]):
                cfg = self.cc('configuration', f'.section .rdata,"dr"\n.globl {name}\n{name}:.long {size}\n.space {size-4}\n'+extra, arch)
                archive = self.root/'configuration.lib'
                archive.unlink(missing_ok=True)
                self.tool(['llvm-ar', 'rcs', archive, cfg])
                for inputs in [[entry, cfg], [entry, archive]]:
                    for gc in ['/opt:ref', '/opt:noref']:
                        reference = self.link('config-ref', inputs, gc, binary=reference_lld('lld-link'))
                        self.env['BALD_CACHE'] = str(self.root/'cache')
                        image = self.link('config-warm', inputs, gc, '/incremental', '--stats')
                        actual = image.directory(10)
                        expected = reference.directory(10)
                        self.assertEqual(actual[1], expected[1], (arch, generation, inputs, gc, self.link_log))
                        if actual[1]:
                            self.assertEqual(image.bytes(*actual), reference.bytes(*expected))
                        self.env['BALD_CACHE'] = '0'
                        fresh = self.link('config-fresh', inputs, gc)
                        self.assertEqual(image.directory(10)[1], fresh.directory(10)[1])
                        if actual[1]:
                            self.assertEqual(image.bytes(*actual), fresh.bytes(*fresh.directory(10)))

        for arch in pe.ARCHES:
            good = '__load_config_used' if arch == 'i686' else '_load_config_used'
            for generation, weak in enumerate([False, True, True, False]):
                alias = self.cc('aliased-configuration', '.section .rdata,"dr"\n.globl load_target\nload_target:.long 8,'+str(generation)+'\n'+
                                ('.weak ' if weak else '.globl ')+good+'\n.set '+good+',load_target\n', arch)
                archive = self.root/'aliased-configuration.lib'; archive.unlink(missing_ok=True)
                self.tool(['llvm-ar', 'rcs', archive, alias])
                for provider in [alias, archive]:
                    objects = [self.entry(arch), provider]
                    expected = self.link('alias-config-reference', objects, '/opt:ref', binary=reference_lld('lld-link'))
                    self.env['BALD_CACHE'] = str(self.root/'cache')
                    image = self.link('alias-config-'+provider.suffix[1:], objects, '/opt:ref', '/incremental', '--stats')
                    self.env['BALD_CACHE'] = '0'
                    fresh = self.link('alias-config-fresh', objects, '/opt:ref')
                    self.assertEqual(image.directory(10)[1], fresh.directory(10)[1])
                    self.assertEqual(image.directory(10)[1], expected.directory(10)[1], (arch, weak, provider))
                    if expected.directory(10)[1]:
                        self.assertEqual(image.bytes(*image.directory(10)), expected.bytes(*expected.directory(10)))

        for arch in pe.ARCHES:
            good = '__load_config_used' if arch == 'i686' else '_load_config_used'
            for stored, declared in [(1, 4), (3, 4), (4, 16), (8, 0xffffffff)]:
                payload = struct.pack('<I', declared)[:stored] + bytes(max(0, stored-4))
                cfg = self.cc('malformed-config', '.section .rdata,"dr"\n.globl '+good+'\n'+good+':\n.byte '+','.join(map(str, payload))+'\n', arch)
                for binary in [reference_lld('lld-link'), BINARY]:
                    result = self.link('malformed-config', [self.entry(arch), cfg], binary=binary, success=False)
                    self.assertNotEqual(result.returncode, 0, (arch, stored, declared, binary))
                    self.assertNotIn('panicked', result.stderr)


def load_tests(loader, tests, pattern):
    selected = [
        'MachoCases.test_f96_dispatcher_winners_and_explicit_selector_definitions',
        'MachoCases.test_f98_metadata_activation_and_archive_order',
        'PeCases.test_f99_multiple_import_owners_and_growing_tables',
        'PeCases.test_f100_zero_ranges_survive_merge_alignment_and_retained_growth',
        'PeCases.test_f101_source_lists_checksums_and_line_references_after_edits',
        'PeCases.test_f102_dependency_identity_channels_and_retained_edits',
        'PeCases.test_f103_load_config_root_extent_and_replacement',
        'Notes.test_f104_foreign_owner_order_and_property_recognition',
        'ScriptSort.test_f105_pattern_scope_sort_composition_and_warm_edits',
        'IcfMasks.test_f106_instruction_pair_identity_and_neighboring_bytes',
    ]
    return unittest.TestSuite(loader.loadTestsFromName(name, sys.modules[__name__]) for name in selected)

if __name__ == '__main__':
    unittest.main()
