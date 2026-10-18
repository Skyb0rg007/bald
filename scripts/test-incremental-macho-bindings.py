#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Execute incremental binding regressions at a nonzero Mach-O load slide.

This small fixture loader uses LLVM's classic rebase table or the independent
chained-fixup decoder, then runs CRT-free code in Unicorn. It does not emulate
dyld symbol interposition or constitute native macOS acceptance coverage.
Pass --expect-bugs to demonstrate the pre-fix linker fails each scenario.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unicorn as uc
from unicorn import arm64_const as arm, x86_const as x86
from script_support import load_script

BINARY = str(Path(sys.argv.pop(1)).resolve())
EXPECT_BUGS = '--expect-bugs' in sys.argv or '--expect-latest-bugs' in sys.argv
LATEST_BUGS = '--expect-latest-bugs' in sys.argv
saved_argv = sys.argv
sys.argv = [__file__, BINARY]
chains = load_script('test-incremental-macho-chains.py')
sys.argv = saved_argv
SLIDE = 0x10000000


def execute(path, arch, chained):
    data = bytearray(path.read_bytes())
    symbols = chains.symbols(data)
    if chained:
        pointers, _ = chains.decoded_chains(data)
        for address, meaning in pointers.items():
            assert meaning[0] == 'rebase', meaning
            struct.pack_into('<Q', data, chains.file_offset(data, address), meaning[1] + SLIDE)
    else:
        table = subprocess.check_output(['llvm-objdump', '--macho', '--rebase', path]).decode()
        for line in table.splitlines():
            words = line.split()
            if len(words) == 4 and words[2].startswith('0x'):
                offset = chains.file_offset(data, int(words[2], 16))
                value = struct.unpack_from('<Q', data, offset)[0]
                struct.pack_into('<Q', data, offset, value + SLIDE)
    if arch == 'arm64':
        machine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        sp, result, pc = arm.UC_ARM64_REG_SP, arm.UC_ARM64_REG_X0, arm.UC_ARM64_REG_PC
    else:
        machine = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        sp, result, pc = x86.UC_X86_REG_RSP, x86.UC_X86_REG_RAX, x86.UC_X86_REG_RIP
    at = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, at)
        if command == 0x19:
            address, memsz, offset, filesz = struct.unpack_from('<QQQQ', data, at + 24)
            if memsz:
                machine.mem_map(address + SLIDE, (memsz + 4095) & ~4095)
                if filesz:
                    machine.mem_write(address + SLIDE, bytes(data[offset:offset + filesz]))
        at += size
    stack, stop = 0x50000000, 0x70000000
    machine.mem_map(stack, 0x100000)
    machine.mem_map(stop, 4096)
    top = stack + 0x100000 - 16
    machine.reg_write(sp, top)
    if arch == 'arm64':
        machine.reg_write(arm.UC_ARM64_REG_LR, stop)
    else:
        machine.mem_write(top, struct.pack('<Q', stop))
    machine.emu_start(symbols['_entry'] + SLIDE, stop, count=100000)
    assert machine.reg_read(pc) == stop, 'instruction budget exhausted'
    return machine.reg_read(result)


def exercise(directory, arch, chained, scenario, value=42):
    directory.mkdir()
    (directory / 'fresh').mkdir()

    def assemble(name, source):
        path = directory / f'{name}.s'
        path.write_text(source + '\n.subsections_via_symbols\n')
        subprocess.run(['clang', '-target', f'{arch}-apple-macos14', '-c', path,
                        '-o', directory / f'{name}.o'], check=True, capture_output=True)

    def function(name, number, weak=False):
        body = f'mov w0,#{number}\nret' if arch == 'arm64' else f'mov ${number},%eax; ret'
        return (f'.text\n.globl _{name}\n' +
                (f'.weak_definition _{name}\n.private_extern _{name}\n' if weak else '') +
                f'_{name}: {body}\n')

    def link(fresh=False):
        output = directory / ('fresh/out' if fresh else 'out')
        process = subprocess.run([BINARY, '--no-fork', '--threads=1', '--stats', '--incremental',
                                  '-dylib', '-arch', arch, '-platform_version', 'macos', '14', '14',
                                  '-install_name', '/bindings.dylib',
                                  '-fixup_chains' if chained else '-no_fixup_chains',
                                  'entry.o', 'a.o', 'b.o', '-o', output], cwd=directory,
                                 env=dict(os.environ, BALD_CACHE='0' if fresh else str(directory / 'cache')),
                                 capture_output=True, timeout=60)
        assert process.returncode == 0, process.stderr.decode()
        return output, process.stderr.decode()

    branch = 'b' if arch == 'arm64' else 'jmp'
    entry = '.text\n.globl _entry\n_entry: '
    pointer = '.data\n.p2align 3\n.globl _ptr\n_ptr: .quad _foo\n'
    absolute = f'.globl _foo\n.set _foo,{value}\n'
    section = '.data\n.p2align 3\n.globl _foo\n_foo: .quad 42\n'
    load_pointer = ('adrp x9,_ptr@PAGE\nldr x0,[x9,_ptr@PAGEOFF]\n' if arch == 'arm64'
                    else 'mov _ptr(%rip),%rax\n')
    if scenario == 'weak_order':
        assemble('entry', entry + f'{branch} _foo\n.data\n.space 64\n')
        assemble('a', function('other', 0))
        assemble('b', function('foo', 41, True))
        link()
        assemble('a', function('other', 1) + function('foo', 42, True))
    elif scenario == 'strength_alias':
        dereference = 'ldr x0,[x0]\n' if arch == 'arm64' else 'mov (%rax),%rax\n'
        assemble('entry', entry + load_pointer + dereference + 'ret\n.data\n.space 64\n' + pointer)
        assemble('a', '.data\n.globl _foo\n.private_extern _foo\n.weak_definition _foo\n_foo: .quad 41\n')
        b = '.data\n.globl _foo,_alias\n.private_extern _foo,_alias\n.weak_definition _alias\n_foo:\n_alias: .quad '
        assemble('b', b + '42\n')
        link()
        assemble('b', b + '43\n.weak_definition _foo\n')
    elif scenario == 'absolute_attribute':
        assemble('entry', entry + load_pointer + 'ret\n.data\n.space 64\n' + pointer)
        assemble('a', function('other', 0))
        assemble('b', '.globl _foo\n.weak_definition _foo\n.set _foo,43\n')
        link()
        assemble('a', function('other', 1) + '.data\n.globl _foo\n.private_extern _foo\n.weak_definition _foo\n_foo: .quad 44\n')
    elif scenario == 'thunk_offset':
        padding = 'nop\n' * (2 if arch == 'arm64' else 8)
        helper = function('helper', 42).replace('_helper: ', '_helper: ' + padding)
        assemble('entry', entry + f'{branch} _helper\n.data\n.space 64\n')
        assemble('a', helper)
        assemble('b', function('unused', 0))
        link()
        assemble('a', helper + 'nop\n' * 160)
        assert 'patch-link:' in link()[1]
        assemble('entry', entry + f'{branch} _helper+8\n.data\n.space 64\n')
    elif scenario == 'section_to_absolute':
        assemble('entry', entry + load_pointer + 'ret\n' + pointer)
        assemble('a', function('other', 0) + section)
        assemble('b', function('unused', 0))
        link()
        assemble('a', function('other', 1) + absolute)
    elif scenario == 'absolute_to_section':
        dereference = 'ldr x0,[x0]\n' if arch == 'arm64' else 'mov (%rax),%rax\n'
        assemble('entry', entry + load_pointer + dereference + 'ret\n.data\n.space 64\n')
        assemble('a', function('other', 0) + absolute)
        assemble('b', '.data\n.globl _ptr\n_ptr: .quad 0\n')
        link()
        assemble('a', function('other', 1) + section)
        assert 'patch-link:' in link()[1]
        assemble('b', pointer)
    elif scenario == 'weak_absolute':
        assemble('entry', entry + load_pointer + 'ret\n.data\n.space 64\n')
        assemble('a', function('other', 0) + '.data\n.globl _ptr\n_ptr: .quad 0\n')
        assemble('b', absolute)
        link()
        assemble('a', function('other', 1) + function('foo', 99, True) + pointer)
    output, log = link()
    fresh, _ = link(True)
    if scenario in ['absolute_to_section', 'weak_absolute']:
        assert 'patch-link:' in log, log
    wanted = (41 if scenario == 'strength_alias' else 43 if scenario == 'absolute_attribute'
              else value if scenario == 'weak_absolute' else 42)
    observed = []
    for image in [output, fresh]:
        try:
            observed.append(execute(image, arch, chained))
        except (uc.UcError, AssertionError) as error:
            observed.append(str(error))
    print(arch, 'chains' if chained else 'classic', scenario, value, observed, 'expected', wanted, flush=True)
    if EXPECT_BUGS:
        return observed != [wanted, wanted]
    assert observed == [wanted, wanted], (arch, chained, scenario, observed, wanted)
    return False


with tempfile.TemporaryDirectory(prefix='bald-macho-binding-runtime-') as temporary:
    root = Path(temporary)
    failed = set()
    for arch in ['x86_64', 'arm64']:
        for scenario in ['weak_order', 'section_to_absolute', 'absolute_to_section', 'weak_absolute', 'thunk_offset',
                         'strength_alias', 'absolute_attribute']:
            for chained in ([False, True] if scenario in ['weak_order', 'section_to_absolute', 'thunk_offset', 'strength_alias', 'absolute_attribute'] else [False]):
                for value in ([0, 42] if scenario == 'weak_absolute' else [42]):
                    directory = root / f'{arch}-{scenario}-{chained}-{value}'
                    if exercise(directory, arch, chained, scenario, value):
                        failed.add(scenario)
    if EXPECT_BUGS:
        required = {'strength_alias', 'absolute_attribute'} if LATEST_BUGS else {
            'weak_order', 'section_to_absolute', 'absolute_to_section', 'weak_absolute', 'thunk_offset'}
        assert required <= failed, failed
