.section .text.foo,"axG",@progbits,foo,comdat
.global foo
.type foo,@function
foo:
.local inner
inner:
ret
