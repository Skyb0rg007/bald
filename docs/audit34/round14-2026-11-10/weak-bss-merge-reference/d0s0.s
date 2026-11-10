.globl _start
_start: ret
.data
.balign 4096
.globl dv
dv: .quad 7
.bss
.balign 8
.zero 8
.section .tag,"a"
.byte 1
