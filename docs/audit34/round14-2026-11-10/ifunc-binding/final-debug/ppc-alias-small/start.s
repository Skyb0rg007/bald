.text
.globl _start
_start:
 bl run
 li 0,1
 sc
 b .
