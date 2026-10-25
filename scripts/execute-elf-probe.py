#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Execute a freestanding arm64/x86-64 ELF probe with only Linux exit.

Used by the Mach-O relocation tests' ELF carriers on hosts without Linux
user-mode QEMU. No dynamic loader or other Linux system calls are provided.
"""
from pathlib import Path
import struct
import sys

import unicorn
from unicorn import arm64_const, x86_const


def execute(path):
    data = Path(path).read_bytes()
    if data[:7] != b'\x7fELF\x02\x01\x01':
        raise ValueError('expected a little-endian ELF64 probe')
    machine = struct.unpack_from('<H', data, 18)[0]
    if machine not in (62, 183):
        raise ValueError(f'unsupported probe machine {machine}')
    arm = machine == 183
    cpu = unicorn.Uc(unicorn.UC_ARCH_ARM64 if arm else unicorn.UC_ARCH_X86,
                     unicorn.UC_MODE_ARM if arm else unicorn.UC_MODE_64)
    entry, phoff = struct.unpack_from('<QQ', data, 24)
    phsize, count = struct.unpack_from('<HH', data, 54)
    for index in range(count):
        kind, flags, offset, address, _, filesz, memsz, _ = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + index * phsize)
        if kind != 1 or not memsz:
            continue
        base = address & -4096
        size = (address - base + memsz + 4095) & -4096
        cpu.mem_map(base, size)
        cpu.mem_write(address, data[offset:offset + filesz])
        permissions = ((unicorn.UC_PROT_READ if flags & 4 else 0)
                       | (unicorn.UC_PROT_WRITE if flags & 2 else 0)
                       | (unicorn.UC_PROT_EXEC if flags & 1 else 0))
        cpu.mem_protect(base, size, permissions)
    result = []

    def syscall(cpu, *unused):
        number = cpu.reg_read(arm64_const.UC_ARM64_REG_X8 if arm else x86_const.UC_X86_REG_RAX)
        if number != (93 if arm else 60):
            raise ValueError(f'unsupported probe syscall {number}')
        result.append(cpu.reg_read(arm64_const.UC_ARM64_REG_X0 if arm else x86_const.UC_X86_REG_RDI) & 255)
        cpu.emu_stop()

    if arm:
        cpu.hook_add(unicorn.UC_HOOK_INTR, syscall)
    else:
        cpu.hook_add(unicorn.UC_HOOK_INSN, syscall, None, 1, 0, x86_const.UC_X86_INS_SYSCALL)
    cpu.emu_start(entry, 0, count=1_000_000, timeout=5_000_000)
    if not result:
        raise ValueError('probe did not exit within its instruction/time budget')
    return result[0]


if __name__ == '__main__':
    sys.exit(execute(sys.argv[1]))
