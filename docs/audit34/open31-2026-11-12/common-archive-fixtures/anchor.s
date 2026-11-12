.text
.globl anchor
.type anchor,@function
anchor:
xor %eax,%eax
ret
.size anchor,.-anchor
.section .note.GNU-stack,"",@progbits
