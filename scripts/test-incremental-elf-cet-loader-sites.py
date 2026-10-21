"""Compare repeated CET scalar repairs with fresh ELF and an independent loader."""
import argparse
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_INSN
from unicorn.x86_const import UC_X86_INS_SYSCALL, UC_X86_REG_RDI, UC_X86_REG_RSP

p = argparse.ArgumentParser()
p.add_argument('binary', type=Path)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--quick', action='store_true')
a = p.parse_args()
binary = str(a.binary.resolve())
rows = []
MASK = (1 << 64) - 1

def sections(image):
    at = struct.unpack_from('<Q', image, 40)[0]
    stride, count = struct.unpack_from('<HH', image, 58)
    return [dict(zip(['name','kind','flags','address','offset','size','link','info','align','entry'],
                struct.unpack_from('<IIQQQQIIQQ', image, at + i * stride))) for i in range(count)]

def symbols(image, table):
    result = {}
    for section in table:
        if section['kind'] != 2:
            continue
        strings = table[section['link']]
        data = image[strings['offset']:strings['offset'] + strings['size']]
        for at in range(section['offset'], section['offset'] + section['size'], 24):
            name, _, _, _, value, _ = struct.unpack_from('<IBBHQQ', image, at)
            result[data[name:data.index(0, name)].decode()] = value
    return result

def loaded(image, entry_pointer, expected):
    table = sections(image)
    names = symbols(image, table)
    bias = 0x40000000
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    at = struct.unpack_from('<Q', image, 32)[0]
    stride, count = struct.unpack_from('<HH', image, 54)
    mapped = set()
    for i in range(count):
        kind, _, offset, address, _, size, memory, _ = struct.unpack_from('<IIQQQQQQ', image, at + stride * i)
        if kind != 1:
            continue
        start, end = (bias + address) & ~4095, (bias + address + memory + 4095) & ~4095
        for page in range(start, end, 4096):
            if page not in mapped:
                machine.mem_map(page, 4096)
                mapped.add(page)
        if size:
            machine.mem_write(bias + address, image[offset:offset + size])
    rela_count = relr_count = 0
    for section in table:
        if section['kind'] != 4 or not section['flags'] & 2:
            continue
        for at in range(section['offset'], section['offset'] + section['size'], 24):
            address, info, addend = struct.unpack_from('<QQq', image, at)
            assert info == 8, (address, info, addend)
            machine.mem_write(bias + address, struct.pack('<Q', (bias + addend) & MASK))
            rela_count += 1
    for section in table:
        if section['kind'] != 19:
            continue
        cursor = 0
        def relocate(address):
            nonlocal relr_count
            value = struct.unpack('<Q', machine.mem_read(bias + address, 8))[0]
            machine.mem_write(bias + address, struct.pack('<Q', (bias + value) & MASK))
            relr_count += 1
        for at in range(section['offset'], section['offset'] + section['size'], 8):
            value = struct.unpack_from('<Q', image, at)[0]
            if value & 1 == 0:
                relocate(value)
                cursor = value + 8
            else:
                for bit in range(1, 64):
                    if value & (1 << bit):
                        relocate(cursor + (bit - 1) * 8)
                cursor += 63 * 8
    machine.mem_map(0x70000000, 65536)
    machine.reg_write(UC_X86_REG_RSP, 0x7000fff0)
    exit_codes = []
    def syscall(uc, _):
        exit_codes.append(uc.reg_read(UC_X86_REG_RDI))
        uc.emu_stop()
    machine.hook_add(UC_HOOK_INSN, syscall, None, 1, 0, UC_X86_INS_SYSCALL)
    machine.emu_start(bias + names['_start'], 0, count=200)
    assert exit_codes == [expected], (entry_pointer, exit_codes, expected)
    return bytes(machine.mem_read(bias + names['pointer'], 32)), rela_count, relr_count, names

cases = itertools.product(['pie','shared'], [False,True], ['direct'] if a.quick else ['direct','regular','thin'],
                          [False] if a.quick else [False,True], ['single','duplicate'] if a.quick else ['single','duplicate','overlap','unordered','wrapped'])
for output, packed, storage, weak, pattern in cases:
    case = f'{output}-{packed}-{storage}-{weak}-{pattern}'
    with tempfile.TemporaryDirectory(prefix='bald-cet-loader-') as temporary:
        root = Path(temporary)
        (root/'scratch').mkdir()
        env = dict(os.environ, BALD_CACHE=str(root/'cache'), RAYON_NUM_THREADS='1', BALD_THREADS='1')
        def run(args, fresh=False):
            result = subprocess.run(args, cwd=root, env=dict(env, BALD_CACHE='0') if fresh else env,
                                    capture_output=True, timeout=120)
            assert result.returncode == 0, (case, result.stderr.decode(errors='replace'))
            return result.stderr.decode(errors='replace')
        function = '.weak' if weak else '.globl'
        start_target = 'pointer' if pattern in ['single','duplicate'] else 'dispatch'
        fixed = f'.text\n.globl _start\n.hidden dispatch\n.hidden pointer\n_start:lea {start_target}(%rip),%r11\ncall *(%r11)\nmov %eax,%edi\nmov $60,%eax\nsyscall\n'
        fixed += ''.join(f'.section .text.{name},"ax"\n{function} {name}\n.hidden {name}\n.type {name},@function\n{name}:endbr64\nmov ${value},%eax\nret\n.size {name},.-{name}\n' for name,value in [('f',11),('g',33),('h',22)])
        (root/'fixed.s').write_text(fixed)
        run(['clang','-c','fixed.s','-o','fixed.o'])
        # Shared RELR requires a provider advertising the loader ABI marker.
        provider = []
        if output == 'shared' and packed:
            (root/'marker.s').write_text('.text\n.globl marker\nmarker:ret\n')
            (root/'marker.map').write_text('GLIBC_ABI_DT_RELR { global: marker; };\n')
            run(['clang','-c','marker.s','-o','marker.o'])
            run(['ld.lld','-shared','--version-script=marker.map','marker.o','-o','marker.so'])
            provider = ['--no-as-needed','marker.so']
        flags = ['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr',
                 '-e','_start','--no-dynamic-linker','-pie' if output=='pie' else '-shared',
                 *(['--pack-dyn-relocs=relr'] if packed else []),*provider,'fixed.o','edit.o' if storage=='direct' else 'edit.a']
        for step,(first,last,addend) in enumerate([('f','g',0),('h','f',-(1<<32)),('f','g',0),('h','f',-(1<<63)+123)]):
            changes = {'single':[(0,first,0)], 'duplicate':[(0,first,0),(0,last,0)],
                       'overlap':[(0,first,0),(4,last,0)], 'unordered':[(8,'g',0),(0,first,0),(4,last,0)],
                       'wrapped':[(0,first,addend)]}[pattern]
            source = '.globl f\n.globl g\n.globl h\n.hidden f\n.hidden g\n.hidden h\n.data\n.p2align 3\n.globl pointer\n.hidden pointer\npointer:\n'
            source += ''.join(f'.reloc pointer+{offset}, R_X86_64_64, {symbol}+{value}\n' for offset,symbol,value in changes)
            source += '.zero 24\n.globl dispatch\n.hidden dispatch\ndispatch:.quad g\n'
            (root/'edit.s').write_text(source)
            run(['clang','-c','edit.s','-o','edit.o'])
            if storage != 'direct':
                archive = root/'edit.a'
                if archive.exists():archive.unlink()
                run(['llvm-ar','rcsDT' if storage=='thin' else 'rcsD','edit.a','edit.o'])
            log = run([binary,*flags,'-o','out'])
            if step:
                assert 'patch-link:' in log, (case,step,log)
            run([binary,*flags,'-o','scratch/fresh'],True)
            image, fresh = (root/'out').read_bytes(), (root/'scratch/fresh').read_bytes()
            assert image == fresh, (case,step,'fresh image differs')
            expected = {'f':11,'g':33,'h':22}[first if pattern=='single' else last if pattern=='duplicate' else 'g']
            cached_memory, rela, relr, names = loaded(image,start_target,expected)
            fresh_memory, _, _, _ = loaded(fresh,start_target,expected)
            assert cached_memory == fresh_memory, (case,step,'loader differs')
            if pattern in ['single','wrapped']:
                expected_pointer = (0x40000000 + names[first] + (addend if pattern=='wrapped' else 0)) & MASK
                assert struct.unpack_from('<Q',cached_memory)[0] == expected_pointer
            if packed:
                assert relr > 0, (case, step, rela, relr)
                if pattern in ['single','duplicate','wrapped']:assert rela == 0, (case,rela)
            else:assert rela == len(changes)+1 and relr == 0, (case,rela,relr)
            assert 'null-link:' in run([binary,*flags,'-o','out']), (case,step,'null declined')
            rows.append(dict(case=case,output=output,packed=packed,storage=storage,weak=weak,pattern=pattern,step=step,
                             route='patch' if 'patch-link:' in log else 'full',rela=rela,relr=relr,bytes_equal=True,loaded_exit=expected))
            a.output.write_text(json.dumps(rows,indent=2)+'\n')
print(f'all {len(rows)} CET loader generations passed')
