#!/usr/bin/env python3
"""F360-F362: frontend reuse policy and TLS addends on actual linked fields."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

BINARY = Path(sys.argv[1]).resolve()
SYSROOT = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip())
LLD = SYSROOT / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
ENV = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')


def run(argv, ok=True, env=ENV):
    result = subprocess.run(list(map(str, argv)), env=env, capture_output=True, timeout=90)
    if ok:
        assert result.returncode == 0, (argv, result.stderr.decode(errors='replace'))
    else:
        assert result.returncode != 0, argv
    return result


class Elf:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.wide = self.data[4] == 2
        self.endian = '<' if self.data[5] == 1 else '>'
        h = self.unpack('16sHHIQQQIHHHHHH' if self.wide else '16sHHIIIIIHHHHHH', 0)
        self.sections = [self.unpack('IIQQQQIIQQ' if self.wide else 'IIIIIIIIII', h[6] + i*h[11]) for i in range(h[12])]
        names = self.payload(self.sections[h[13]])
        self.names = {names[s[0]:].split(b'\0', 1)[0].decode(): s for s in self.sections}

    def unpack(self, fmt, off):
        return struct.unpack_from(self.endian + fmt, self.data, off)

    def payload(self, section):
        return self.data[section[4]:section[4]+section[5]]

    def section(self, name):
        return self.payload(self.names[name])

    def symbol(self, name):
        table = self.names['.symtab']
        names = self.payload(self.sections[table[6]])
        for off in range(table[4], table[4]+table[5], table[9]):
            sym = self.unpack('IBBHQQ' if self.wide else 'IIIBBH', off)
            if names[sym[0]:].split(b'\0', 1)[0].decode() == name:
                return sym[4] if self.wide else sym[1]
        raise AssertionError(name)


with tempfile.TemporaryDirectory(prefix='bald-tls-reuse-') as tmp:
    root = Path(tmp)
    gnu, lld = root/'ld', root/'ld.lld'
    gnu.symlink_to(BINARY)
    lld.symlink_to(BINARY)
    serial = 0

    def assemble(target, source):
        global serial
        serial += 1
        asm = root/f'input-{serial}.s'
        asm.write_text(source)
        obj = asm.with_suffix('.o')
        run(['clang', '--target='+target, '-c', asm, '-o', obj])
        return obj

    def link(driver, objects, flags=(), ok=True):
        global serial
        serial += 1
        path = root/f'out-{serial}'
        command = [LLD, '-flavor', 'gnu'] if driver == 'reference' else [driver, '--no-fork']
        result = run([*command, *flags, *objects, '-o', path], ok)
        return Elf(path) if ok else result

    tls = '\n.section .tbss,"awT",@nobits\n.p2align 4\n.globl tv\n.type tv,@tls_object\ntv: .zero 32\n.size tv,32\n'
    # F362: the real -4 PC bias is removed before preserving the LLD symbol
    # addend. GNU deliberately drops that symbol addend on these rewrites.
    for addend in [0, 8, -8]:
        for kind in ['gd', 'desc']:
            sequence = (f'.byte 0x66\nleaq tv{addend:+}@tlsgd(%rip),%rdi\n.word 0x6666\nrex64 call __tls_get_addr@PLT\n'
                        if kind == 'gd' else f'leaq tv{addend:+}@tlsdesc(%rip),%rax\ncall *tv@tlscall(%rax)\n')
            obj = assemble('x86_64-linux-gnu', '.text\n.globl _start\n_start:\n'+sequence+'ret\n.globl __tls_get_addr\n__tls_get_addr: ret\n'+tls)
            for driver in [gnu, lld, 'reference']:
                image = link(driver, [obj], ['-no-pie'])
                off = 12 if kind == 'gd' else 3
                value = struct.unpack_from('<i', image.section('.text'), off)[0]
                assert value == -32 + (0 if driver == gnu else addend), (kind, addend, driver, value)
    print('F362: x86-64 GD/DESC local-exec positive, zero and negative addends pass')

    # F361: i386 GOTIE is rewritten to an immediate, never a neighboring slot.
    for addend in [0, 8, -8]:
        obj = assemble('i386-linux-gnu', f'.text\n.globl _start\n_start: movl tv@gotntpoff{addend:+}(%ebx),%eax\nret\n'+tls)
        for driver in [gnu, lld, 'reference']:
            image = link(driver, [obj], ['-no-pie'])
            code = image.section('.text')
            value = struct.unpack_from('<i', code, 2)[0]
            assert code[:2] == b'\xc7\xc0', (driver, code.hex())
            assert value == -32 + (0 if driver == gnu else addend), (driver, addend, value)
    print('F361: i386 local GOTIE uses frontend-specific S+A, with no GOT load')

    # PPC32 marked GD and IE follow LLD's LE rewrites with S+A.
    for kind in ['ie', 'gd']:
        for addend in [0, 8, -8]:
            source = (f'lwz 3,tv{addend:+}@got@tprel(30)\nadd 3,3,tv@tls\n'
                      if kind == 'ie' else f'addi 3,30,tv{addend:+}@got@tlsgd\nbl __tls_get_addr(tv{addend:+}@tlsgd)\n')
            obj = assemble('powerpc-linux-gnu', '.text\n.globl _start\n_start:\n'+source+'blr\n.globl __tls_get_addr\n__tls_get_addr: blr\n'+tls.replace('@nobits', '%nobits').replace('@tls_object','%tls_object'))
            actual = link(lld, [obj], ['-no-pie'])
            reference = link('reference', [obj], ['-no-pie'])
            assert actual.section('.text')[:8] == reference.section('.text')[:8], (kind, addend, actual.section('.text').hex(), reference.section('.text').hex())
    print('F361: PPC32 marked GD/IE local-exec positive, zero and negative addends match LLD')

    # GNU descriptor-to-IE rewrites discard the symbol addend; LLD keeps
    # its documented address addend. Decode the final load destination.
    provider = assemble('x86_64-linux-gnu', tls.replace('tv', 'etls'))
    serial += 1
    library = root/f'lib-{serial}.so'
    run([LLD,'-flavor','gnu','-shared',provider,'-o',library])
    obj = assemble('x86_64-linux-gnu', '.text\n.globl _start\n_start: leaq etls+8@tlsdesc(%rip),%rax\ncall *etls@tlscall(%rax)\nret\n')
    for driver in [gnu,lld,'reference']:
        image = link(driver,[obj,library],['-no-pie'])
        code = image.section('.text')
        destination = image.names['.text'][3]+7+struct.unpack_from('<i',code,3)[0]
        assert destination == image.names['.got'][3]+(0 if driver == gnu else 8), (driver,hex(destination),image.names['.got'])
    print('F361: x86-64 imported DESC-to-IE respects GNU/LLD addend policy')

    # GNU PPC64 GD-to-IE must allocate and address the S+A TP slot, while
    # the unimplemented LLD addended-slot form is diagnosed explicitly.
    provider = assemble('powerpc64le-linux-gnu', '.abiversion 2\n'+tls.replace('tv','etls').replace('@nobits','%nobits').replace('@tls_object','%tls_object'))
    serial += 1
    library = root/f'lib-{serial}.so'
    run([LLD,'-flavor','gnu','-shared',provider,'-o',library])
    obj = assemble('powerpc64le-linux-gnu', '.abiversion 2\n.text\n.globl _start\n_start: addis 3,2,etls+8@got@tlsgd@ha\naddi 3,3,etls+8@got@tlsgd@l\nbl __tls_get_addr(etls@tlsgd)\nnop\nblr\n.globl __tls_get_addr\n__tls_get_addr: blr\n')
    image = link(gnu,[obj,library],['-no-pie'])
    relocations = image.section('.rela.dyn')
    assert any(struct.unpack_from('<QQq',relocations,i)[1]&0xffffffff == 73 and struct.unpack_from('<QQq',relocations,i)[2] == 8 for i in range(0,len(relocations),24)), relocations.hex()
    result = link(lld,[obj,library],['-no-pie'],False)
    assert b'nonzero symbol addend' in result.stderr, result.stderr
    print('F361: GNU PPC64 imported GD-to-IE uses an addend-keyed TP slot; LLD diagnoses unsupported addended slots')

    provider = assemble('loongarch64-linux-gnu', tls.replace('tv','etls').replace('@nobits','%nobits').replace('@tls_object','%tls_object'))
    serial += 1
    library = root/f'lib-{serial}.so'
    run([LLD,'-flavor','gnu','-shared',provider,'-o',library])
    obj = assemble('loongarch64-linux-gnu', '.type etls,%tls_object\n.text\n.globl _start\n_start: .reloc .,R_LARCH_TLS_DESC_PC_HI20,etls+8\npcalau12i $a0,0\n.reloc .,R_LARCH_TLS_DESC_PC_LO12,etls+8\naddi.d $a0,$a0,0\n.reloc .,R_LARCH_TLS_DESC_LD,etls+8\nld.d $ra,$a0,0\n.reloc .,R_LARCH_TLS_DESC_CALL,etls+8\njirl $ra,$ra,0\n')
    for driver in [gnu,lld]:
        result = link(driver,[obj,library],['-no-pie'],False)
        assert b'nonzero symbol addend' in result.stderr, result.stderr
    print('F361: LoongArch imported DESC-to-IE refuses unsupported addends before emitting a neighboring-slot access')

    # F360: force a full retained relink rather than a null-link shortcut.
    # The same args/output are reused while only argv[0] changes personality.
    source = '.text\n.globl fn\nfn: adrp x0,:tlsdesc:tv+8\nldr x1,[x0,:tlsdesc_lo12:tv+8]\nadd x0,x0,:tlsdesc_lo12:tv+8\n.tlsdesccall tv\nblr x1\nret\n'+tls
    obj = assemble('aarch64-linux-gnu', source)
    cache_env = dict(os.environ, DEBUGINFOD_URLS='')
    for first, second in [(gnu,lld),(lld,gnu)]:
        serial += 1
        output = root/f'reuse-{serial}'
        cache_env['BALD_CACHE'] = str(output)+'.cache'
        run([first,'--no-fork','-shared',obj,'-o',output], env=cache_env)
        result = run([second,'--no-fork','-shared',obj,'-o',output,'--stats'], env=cache_env)
        reused = Elf(output).section('.text')
        cold = link(second,[obj],['-shared']).section('.text')
        assert reused == cold, (first,second,reused.hex(),cold.hex())
        assert b'incremental elf-relocations: reused 1 groups' not in result.stderr, result.stderr
    print('F360: AArch64 allocated TLSDESC personality toggles match cold output in both directions')

    # Exercise both proof routes on every architecture whose applier reads
    # frontend policy. Even an equal result needs a key bound to that policy.
    for target, word, prefix in [
        ('aarch64-linux-gnu', '.quad', ''),
        ('arm-linux-gnueabihf', '.word', ''),
        ('riscv64-linux-gnu', '.quad', ''),
        ('loongarch64-linux-gnu', '.quad', ''),
        ('powerpc64le-linux-gnu', '.quad', '.abiversion 2\n'),
        ('s390x-linux-gnu', '.quad', ''),
        ('sparcv9-linux-gnu', '.xword', ''),
    ]:
        obj = assemble(target, prefix+'.data\n.globl ptr\nptr: '+word+' target\n.globl target\ntarget: '+word+' 1\n')
        for first, second in [(gnu,lld),(lld,gnu)]:
            serial += 1
            output = root/f'policy-{serial}'
            cache_env['BALD_CACHE'] = str(output)+'.cache'
            run([first,'--no-fork',obj,'-o',output,'--stats'], env=cache_env)
            result = run([second,'--no-fork',obj,'-o',output,'--stats'], env=cache_env)
            cold = link(second,[obj])
            assert Elf(output).section('.data') == cold.section('.data'), (target,first,second)
            assert b'incremental elf-relocations: reused 0 groups, rebuilt 1 groups' in result.stderr, (target,result.stderr)
    print('F360: AArch64/ARM/RISC-V/LoongArch/PPC64/s390x/SPARC policy toggles rebuild and match cold output')
