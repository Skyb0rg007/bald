#!/usr/bin/env python3
"""F335/F336/F337/F359: decode actual ELF fields and instruction destinations."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

BINARY = Path(sys.argv[1]).resolve()
SYSROOT = subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()
LLD = Path(SYSROOT) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
ENV = dict(os.environ, BALD_CACHE='off')


def run(args, ok=True):
    result = subprocess.run([str(x) for x in args], env=ENV, capture_output=True)
    if ok:
        assert result.returncode == 0, (args, result.stderr.decode(errors='replace'))
    else:
        assert result.returncode != 0, args
    return result


class Elf:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.wide = self.data[4] == 2
        self.endian = '<' if self.data[5] == 1 else '>'
        header = self.unpack('16sHHIQQQIHHHHHH' if self.wide else '16sHHIIIIIHHHHHH', 0)
        self.sections = [self.unpack('IIQQQQIIQQ' if self.wide else 'IIIIIIIIII', header[6] + i * header[11]) for i in range(header[12])]
        names = self.payload(self.sections[header[13]])
        self.names = {names[s[0]:].split(b'\0', 1)[0].decode(): s for s in self.sections}
        self.phdrs = [self.unpack('IIQQQQQQ' if self.wide else 'IIIIIIII', header[5] + i * header[9]) for i in range(header[10])]

    def unpack(self, fmt, off):
        return struct.unpack_from(self.endian + fmt, self.data, off)

    def payload(self, section):
        return self.data[section[4]:section[4] + section[5]]

    def section(self, name):
        return self.payload(self.names[name])

    def symbol(self, name):
        table = self.names['.symtab']
        names = self.payload(self.sections[table[6]])
        for off in range(table[4], table[4] + table[5], table[9]):
            sym = self.unpack('IBBHQQ' if self.wide else 'IIIBBH', off)
            if names[sym[0]:].split(b'\0', 1)[0].decode() == name:
                return sym[4] if self.wide else sym[1]
        raise AssertionError(name)

    def at(self, address, size):
        for section in self.sections:
            if section[1] != 8 and section[3] <= address and address + size <= section[3] + section[5]:
                return self.data[section[4] + address - section[3]:section[4] + address - section[3] + size]
        raise AssertionError(hex(address))


def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


with tempfile.TemporaryDirectory(prefix='bald-relocation-siblings-') as tmp:
    root = Path(tmp)
    gnu = root / 'ld'
    lld = root / 'ld.lld'
    gnu.symlink_to(BINARY)
    lld.symlink_to(BINARY)
    serial = 0

    def assemble(target, source):
        global serial
        serial += 1
        asm = root / f'{serial}.s'
        obj = asm.with_suffix('.o')
        asm.write_text(source)
        run(['clang', '--target=' + target, '-c', asm, '-o', obj])
        return obj

    def link(driver, objects, flags=(), ok=True):
        global serial
        serial += 1
        image = root / f'output-{serial}'
        command = [LLD, '-flavor', 'gnu'] if driver == 'reference' else [driver]
        result = run([*command, *flags, *objects, '-o', image], ok)
        if not ok:
            assert not image.exists(), image
            return result
        return Elf(image)

    # F335: PLT-relative words are valid in data as well as in code.
    provider = assemble('aarch64-linux-gnu', '.text\n.globl provider\n.type provider,%function\nprovider: ret\n')
    shared_path = root / 'provider.so'
    run([LLD, '-flavor', 'gnu', '-shared', provider, '-o', shared_path])
    for target in ['weak', 'defined', 'preemptible']:
        definition = '.weak hook\n.type hook,%function\n' if target == 'weak' else '.globl hook\n.type hook,%function\nhook: ret\n'
        obj = assemble('aarch64-linux-gnu', '.text\n.globl _start\n_start: ret\n' + definition + '\n.section .rodata,"a"\n.globl table\ntable: .reloc .,R_AARCH64_PLT32,hook\n.word 0\n')
        for driver in [gnu, lld, 'reference']:
            for mode in ['-pie', '-no-pie'] if target != 'preemptible' else ['-shared']:
                image = link(driver, [obj, shared_path], [mode, '--no-as-needed', '-z', 'dynamic-undefined-weak'])
                place = image.symbol('table')
                delta = struct.unpack(image.endian + 'i', image.at(place, 4))[0]
                expected = image.symbol('hook') if target == 'defined' else image.names['.plt'][3] + 32
                assert place + delta == expected, (target, driver, mode, hex(place + delta), hex(expected))
    print('F335: weak/defined/preemptible AArch64 data PLT32 destinations pass')

    # F337: ignored strong references retain branch instructions and frontend policy.
    arm_source = '.syntax unified\n.text\n.globl _start\n_start: bl missing\nbx lr\n.thumb\n.globl thumb\n.thumb_func\nthumb: bl missing\nbx lr\n'
    for weak in [False, True]:
        obj = assemble('arm-linux-gnueabihf', arm_source + ('.weak missing\n' if weak else ''))
        for driver in [gnu, lld, 'reference']:
            image = link(driver, [obj], ['--unresolved-symbols=ignore-all'])
            place = image.symbol('_start')
            instruction = int.from_bytes(image.at(place, 4), 'little')
            thumb = image.at(image.symbol('thumb') & ~1, 4)
            if weak and driver != 'reference':
                assert instruction == 0xe320f000 and thumb == bytes.fromhex('aff30080'), (driver, hex(instruction), thumb.hex())
            elif driver == gnu:
                assert instruction & 0xff000000 == 0xeb000000
                assert place + 8 + (signed(instruction & 0xffffff, 24) << 2) == 0
                assert thumb != bytes.fromhex('aff30080')
            else:
                assert instruction == 0xebffffff and thumb == bytes.fromhex('00f000f8'), (driver, hex(instruction), thumb.hex())
    obj = assemble('powerpc-linux-gnu', '.text\n.globl _start\n_start: bl missing\nblr\n')
    for driver in [gnu, lld, 'reference']:
        for flags in ([[]] if driver == 'reference' else [[], ['-Ttext=0x1000', '--image-base=0']]):
            image = link(driver, [obj], ['--unresolved-symbols=ignore-all', *flags])
            place = image.symbol('_start')
            instruction = int.from_bytes(image.at(place, 4), 'big')
            target = (place + signed(instruction & 0x3fffffc, 26)) & 0xffffffff
            assert target != place, (driver, flags)
            if flags:
                assert target == 0, (driver, hex(target))
            else:
                # The long thunk's LIS/ADDI construct the real zero target.
                thunk = image.at(target, 16)
                if thunk[:4] == bytes.fromhex('7c0802a6'):
                    thunk = image.at(target, 32)
                    high, low = struct.unpack('>II', thunk[16:24])
                    destination = target + 8 + (signed(high & 0xffff, 16) << 16) + signed(low & 0xffff, 16)
                else:
                    high, low = struct.unpack('>II', thunk[:8])
                    destination = (signed(high & 0xffff, 16) << 16) + signed(low & 0xffff, 16)
                assert destination & 0xffffffff == 0, (driver, thunk.hex(), hex(destination))
                assert thunk[-4:] == bytes.fromhex('4e800420'), thunk.hex()
    obj = assemble('aarch64-linux-gnu', '.text\n.globl _start\n_start: cbz x0,missing\ntbz x0,#1,missing\nb.eq missing\nret\n')
    result = link(gnu, [obj], ['--unresolved-symbols=ignore-all'], ok=False)
    assert b'conditional branch to undefined symbol' in result.stderr
    for driver in [lld, 'reference']:
        image = link(driver, [obj], ['--unresolved-symbols=ignore-all'])
        place = image.symbol('_start')
        words = struct.unpack('<III', image.at(place, 12))
        assert words == (0xb4000020, 0x36080020, 0x54000020), words
    print('F337: ARM/Thumb strong and weak calls, PPC32 direct/thunk targets, AArch64 conditional policy pass')

    # F336: a symbol addend must change the TLS value, never the slot address.
    x86 = assemble('x86_64-linux-gnu', '.text\n.globl _start\n_start: movq x@gottpoff+8(%rip),%rax\nret\n.section .tdata,"awT",@progbits\n.p2align 3\n.globl x\nx: .quad 3,7\n')
    for driver in [gnu, lld, 'reference']:
        for mode in ['-pie', '-no-pie']:
            image = link(driver, [x86], [mode])
            instruction = image.at(image.symbol('_start'), 7)
            assert instruction[:3] == bytes.fromhex('48c7c0')
            offset = struct.unpack('<i', instruction[3:])[0]
            assert offset == (-16 if driver == gnu else -8), (driver, offset)
    for driver in [gnu, lld]:
        result = link(driver, [x86], ['-shared'], ok=False)
        assert b'initial-exec TLS GOT relocation' in result.stderr
    if os.uname().machine == 'x86_64':
        native = assemble('x86_64-linux-gnu', '.text\n.globl _start\n_start: mov $158,%eax\nmov $0x1002,%edi\nlea block+16(%rip),%rsi\nsyscall\nmovq x@gottpoff+8(%rip),%rax\nmov %fs:(%rax),%edi\nmov $60,%eax\nsyscall\n.section .tdata,"awT",@progbits\n.p2align 3\nx: .quad 3,7\n.data\nblock: .quad 3,7\n')
        for driver, expected in [(gnu, 3), (lld, 7), ('reference', 7)]:
            image = link(driver, [native])
            # Find the exact last output file generated by link().
            execution = subprocess.run([root / f'output-{serial}'])
            assert execution.returncode == expected, (driver, execution.returncode)
    for triple, abi, endian in [('powerpc64le-linux-gnu', 2, '<'), ('powerpc64-linux-gnu', 2, '>'), ('powerpc64-linux-gnu', 1, '>')]:
        ppc = assemble(triple, f'.abiversion {abi}\n.text\n.globl _start\n_start: addis 3,2,(x+8)@got@tprel@ha\nld 3,(x+8)@got@tprel@l(3)\nblr\n.section .tdata,"awT",@progbits\n.p2align 3\n.globl x\nx: .quad 3,7\n')
        for driver in [lld, 'reference']:
            if abi == 1:
                # LLD rejects explicit ELFv1 inputs before TLS relaxation;
                # GNU supports them and keeps its keyed-slot checks below.
                result = link(driver, [ppc], ok=False)
                diagnostic = (b'ABI version 1 is not supported' if driver == 'reference'
                              else b'ppc64 ELFv1 ABI is incompatible with ELFv2')
                assert diagnostic in result.stderr, result.stderr
            else:
                image = link(driver, [ppc])
                assert struct.unpack(endian + 'II', image.at(image.symbol('_start'), 8)) == (0x60000000, 0x3c6d0000)
        image = link(gnu, [ppc])
        assert struct.unpack(endian + 'q', image.section('.got')[-8:])[0] == -0x7000 + 8
        # The same slot is shared by both halves and duplicates, with A in the
        # loader record rather than in either instruction's slot address.
        for visibility in ['import', 'hidden']:
            definition = '' if visibility == 'import' else '.section .tdata,"awT",@progbits\n.globl x\n.hidden x\nx: .quad 3,7\n'
            for addend in [0, 8, -8]:
                source = f'.abiversion {abi}\n.text\n.globl _start\n_start: addis 3,2,(x{addend:+})@got@tprel@ha\nld 3,(x{addend:+})@got@tprel@l(3)\nblr\n' + definition
                obj = assemble(triple, source)
                image = link(gnu, [obj], ['-shared'])
                records = image.section('.rela.dyn')
                tprel = [struct.unpack(endian + 'QQq', records[i:i+24]) for i in range(0, len(records), 24) if struct.unpack(endian + 'Q', records[i+8:i+16])[0] & 0xffffffff == 73]
                assert len(tprel) == 1 and tprel[0][2] == addend, (triple, abi, visibility, addend, tprel)
                assert (tprel[0][1] >> 32 == 0) == (visibility == 'hidden')
                if addend:
                    result = link(lld, [obj], ['-shared'], ok=False)
                    diagnostic = (b'initial-exec TLS GOT relocation' if abi == 2
                                  else b'ppc64 ELFv1 ABI is incompatible with ELFv2')
                    assert diagnostic in result.stderr, result.stderr
    loong = assemble('loongarch64-linux-gnu', '.text\n.globl _start\n_start: pcalau12i $a0,%ie_pc_hi20(x+8)\nld.d $a0,$a0,%ie_pc_lo12(x+8)\nret\n.section .tdata,"awT",@progbits\n.globl x\nx: .dword 3,7\n')
    for driver in [lld, 'reference']:
        image = link(driver, [loong])
        assert image.at(image.symbol('_start'), 8) == bytes.fromhex('0000400304208003')
    for driver in [gnu, lld]:
        result = link(driver, [loong], ['-shared'], ok=False)
        assert b'initial-exec TLS GOT relocation' in result.stderr
    result = link(gnu, [loong], ok=False)
    assert b'initial-exec TLS GOT relocation' in result.stderr
    print('F336: x86-64 TLS execution, PPC64 keyed slots/loader addends, LoongArch IE relaxation/refusals pass')

    # F359: GNU's x86-64 stack header alignment is frontend-specific.
    for note in ['', '.section .note.GNU-stack,"",@progbits\n']:
        obj = assemble('x86_64-linux-gnu', '.text\n.globl _start\n_start: ret\n' + note)
        for driver in [gnu, lld, 'reference']:
            for flag in ['execstack', 'noexecstack']:
                image = link(driver, [obj], ['-z', flag])
                stack = next(p for p in image.phdrs if p[0] == 0x6474e551)
                assert stack[7] == (16 if driver == gnu else 0), (driver, stack)
                assert bool(stack[1] & 1) == (flag == 'execstack')
    print('F359: GNU/LLD stack alignment and permission controls pass')
