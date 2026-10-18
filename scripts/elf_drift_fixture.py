"""Shared ELF/archive inputs for dependency-proof regressions and timings."""
ENTRY='.text\n.globl _start\n_start:call foo\nmovl %eax,%edi\ncall helper\nmovl $60,%eax\nsyscall\n'
HELPER='.text\n.globl helper\n.type helper,@function\nhelper:xorl %eax,%eax\nret\n.size helper,.-helper\n'
DEBUG='.section .debug_abbrev,"",@progbits\n.byte 1,0x11,1,0x25,8,0x11,1,0x12,6,0,0\n.byte 2,0x2e,0,3,8,0x11,1,0x12,6,0,0,0\n.section .debug_info,"",@progbits\n.Linfo:\n.long .Lend-.Lunit\n.Lunit:.short 4\n.long 0\n.byte 8,1\n.rept 512\n.ascii "repeat-producer!"\n.endr\n.byte 0\n.quad foo\n.long .Lfend-foo\n.Ldie:\n.byte 2\n.asciz "NAMEHERE"\n.quad foo\n.long .Lfend-foo\n.byte 0\n.Lend:\n.section .debug_gnu_pubnames,"",@progbits\n.long .Lpubend-.Lpub\n.Lpub:.short 2\n.long .Linfo\n.long .Lend-.Linfo\n.long .Ldie-.Linfo\n.byte 0x30\n.asciz "NAMEHERE"\n.long 0\n.Lpubend:\n'
SCRIPT='SECTIONS { .text 0x401000 : { *(.text) } .data 0x402000 : { *(.data) } .debug_abbrev 0 : { *(.debug_abbrev) } .debug_info 0 : { lib.a:a.o(.debug_custom_info) } .debug_gnu_pubnames 0 : { lib.a:a.o(.debug_custom_pubs) } }'

def source(kind,name,value,count=0):
    body='movl value(%rip),%eax\nret' if kind=='data-icf' else f'movl ${value},%eax\nret'
    extra=''.join(f'.section .text.f{i},"ax",@progbits\n.globl f{i}\n.type f{i},@function\nf{i}:ret\n.size f{i},.-f{i}\n' for i in range(count))
    debug=DEBUG
    if kind=='script-gdb':debug=debug.replace('.debug_info,','.debug_custom_info,').replace('.debug_gnu_pubnames,','.debug_custom_pubs,')
    return f'.text\n.globl foo\n.type foo,@function\nfoo:{body}\n.Lfend:\n.size foo,.-foo\n.data\n.globl value\n.type value,@object\nvalue:.long {value}\n.size value,4\n'+extra+debug.replace('NAMEHERE',name)

def options(kind):
    return {'gdb':['--gdb-index'],'gdb-body':['--gdb-index'],'script-gdb':['--gdb-index','-T','map.ld'],'compressed':['--compress-debug-sections=zlib'],'code-rule':['--compress-sections=.debug_info=zlib'],'data-icf':['--icf=all']}.get(kind,[])
