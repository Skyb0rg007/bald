// Independent PAuthABI consumer. Both ordinary and AUTH records are applied
// before comparing pointers, calling an IFUNC through its canonical IPLT,
// and comparing real ordinary/authenticated TLSDESC results.
.arch armv8.3-a
.section .text.start,"ax",@progbits
.globl _start
_start:
 adr x26,_start
 mov x27,#0x400000
 sub x26,x26,x27
 adr x19,__relr_begin
 adr x20,__relr_end
 mov x16,#0
 bl apply_relr
 adr x19,__auth_relr_begin
 adr x20,__auth_relr_end
 mov x16,#1
 bl apply_relr
 adr x19,__rela_begin
 adr x20,__rela_end
 bl apply_rela
 // The ordinary IRELATIVE writes the canonical IPLT's IGOT slot.
 adr x19,__plt_begin
 adr x20,__plt_end
 bl apply_rela
 b checks
apply_relr:
 str x30,[sp,#-16]!
 mov x27,#0
1:
 cmp x19,x20
 b.eq 5f
 ldr x25,[x19],#8
 tbnz x25,#0,3f
 add x21,x25,x26
 bl relr_one
 add x27,x21,#8
 b 1b
3:
 lsr x28,x25,#1
 mov x21,x27
4:
 cbz x28,6f
 tbz x28,#0,7f
 bl relr_one
7:
 lsr x28,x28,#1
 add x21,x21,#8
 b 4b
6:
 add x27,x27,#504
 b 1b
5:
 ldr x30,[sp],#16
 ret
relr_one:
 str x30,[sp,#-16]!
 ldr x23,[x21]
 mov x22,x23
 cbz x16,8f
 sxtw x22,w23
8:
 add x22,x22,x26
 cbz x16,9f
 bl sign_one
9:
 str x22,[x21]
 ldr x30,[sp],#16
 ret
apply_rela:
 str x30,[sp,#-16]!
10:
 cmp x19,x20
 b.eq 19f
 ldr x21,[x19]
 add x21,x21,x26
 // The type is the low 32 bits of the native-endian 64-bit r_info.
 ldr x24,[x19,#8]
 ldr x22,[x19,#16]
 cmp w24,#1031
 b.eq plain_descriptor
 cmp w24,#1043
 b.eq auth_descriptor
 add x22,x22,x26
 cmp w24,#1032
 b.eq 11f
 cmp w24,#1044
 b.ne 12f
11:
 blr x22
 mov x22,x0
12:
 cmp w24,#1027
 b.eq 13f
 cmp w24,#1032
 b.eq 13f
 cmp w24,#1041
 b.eq 14f
 cmp w24,#1044
 b.ne fail
14:
 ldr x23,[x21]
 bl sign_one
13:
 str x22,[x21]
 b next_rela
plain_descriptor:
 adr x22,plain_tls_resolver
 str x22,[x21]
 ldr x22,[x19,#16]
 add x22,x22,#16
 str x22,[x21,#8]
 b next_rela
auth_descriptor:
 adr x22,auth_tls_resolver
 ldr x23,[x21]
 bl sign_one
 str x22,[x21]
 add x21,x21,#8
 ldr x22,[x19,#16]
 add x22,x22,#16
 ldr x23,[x21]
 bl sign_one
 str x22,[x21]
next_rela:
 add x19,x19,#24
 b 10b
19:
 ldr x30,[sp],#16
 ret
sign_one:
 ubfx x17,x23,#32,#16
 tbz x23,#63,20f
 mov x18,x17
 mov x17,x21
 bfi x17,x18,#48,#16
20:
 ubfx x18,x23,#60,#2
 cmp x18,#1
 b.eq 21f
 cmp x18,#2
 b.eq 22f
 cmp x18,#3
 b.eq 23f
 pacia x22,x17
 ret
21: pacib x22,x17
 ret
22: pacda x22,x17
 ret
23: pacdb x22,x17
 ret
checks:
.globl p_value
p_value:
 adrp x9,:got:value
 ldr x10,[x9,:got_lo12:value]
.globl a_value
a_value:
 adrp x9,:got_auth:value
 add x9,x9,:got_auth_lo12:value
 ldr x11,[x9]
 autda x11,x9
 cmp x10,x11
 b.ne fail
 ldr x0,[x11]
 cmp x0,#1234
 b.ne fail
.globl p_target
p_target:
 adrp x9,:got:target
 ldr x10,[x9,:got_lo12:target]
.globl a_target
a_target:
 adrp x9,:got_auth:target
 add x9,x9,:got_auth_lo12:target
 ldr x11,[x9]
 autia x11,x9
 cmp x10,x11
 b.ne fail
 blr x11
 cmp x0,#42
 b.ne fail
.globl p_choose
p_choose:
 adrp x9,:got:choose
 ldr x10,[x9,:got_lo12:choose]
.globl a_choose
a_choose:
 adrp x9,:got_auth:choose
 add x9,x9,:got_auth_lo12:choose
 ldr x11,[x9]
 autia x11,x9
 cmp x10,x11
 b.ne fail
 blr x11
 cmp x0,#42
 b.ne fail
 adr x9,resolver_runs
 ldr x0,[x9]
 cbz x0,fail
 adr x9,__tls_image
 sub x9,x9,#16
 msr tpidr_el0,x9
.globl p_tls
p_tls:
 adrp x9,:tlsdesc:tls
 ldr x1,[x9,:tlsdesc_lo12:tls]
 add x0,x9,:tlsdesc_lo12:tls
 blr x1
 mov x25,x0
.globl a_tls
a_tls:
 adrp x9,:tlsdesc_auth:tls
 ldr x1,[x9,:tlsdesc_auth_lo12:tls]
 add x0,x9,:tlsdesc_auth_lo12:tls
 blraa x1,x0
 cmp x0,x25
 b.ne fail
 mrs x1,tpidr_el0
 ldr w0,[x1,x0]
 cmp w0,#77
 b.ne fail
 // These two slots gain an additional opposite-kind contribution in cache tests.
 adrp x9,:got_auth:cache_auth_only
 add x9,x9,:got_auth_lo12:cache_auth_only
 ldr x11,[x9]
 autda x11,x9
 ldr x0,[x11]
 cmp x0,#12
 b.ne fail
 adrp x9,:got:cache_plain_only
 ldr x11,[x9,:got_lo12:cache_plain_only]
 ldr x0,[x11]
 cmp x0,#34
 b.ne fail
 // A stable AUTH_ABS64 field changes from unsigned weak-null to signed
 // (and packed) when a separate input contributes the weak definition.
 adrp x9,:got:cache_weak
 ldr x10,[x9,:got_lo12:cache_weak]
 adr x9,auth_weak_pointer
 ldr x11,[x9]
 cbnz x10,weak_present
 cbnz x11,fail
 b weak_done
weak_present:
 autda x11,x9
 cmp x10,x11
 b.ne fail
 ldr x0,[x11]
 cmp x0,#55
 b.ne fail
weak_done:
 mov x0,#0
 b exit
fail:
 mov x0,#1
exit:
 mov x8,#93
 svc #0
.globl target
.hidden target
.type target,@function
target:
 mov x0,#42
 ret
.globl choose
.hidden choose
.type choose,@gnu_indirect_function
choose:
 adr x9,resolver_runs
 ldr x10,[x9]
 add x10,x10,#1
 str x10,[x9]
 adr x0,target
 ret
plain_tls_resolver:
 ldr x0,[x0,#8]
 ret
auth_tls_resolver:
 stp x1,x2,[sp,#-16]!
 ldr x1,[x0,#8]
 add x2,x0,#8
 autda x1,x2
 mov x0,x1
 ldp x1,x2,[sp],#16
 ret
.data
.p2align 3
.globl value
.hidden value
value:.quad 1234
resolver_runs:.quad 0
.globl cache_auth_only,cache_plain_only
.hidden cache_auth_only,cache_plain_only
cache_auth_only:.quad 12
cache_plain_only:.quad 34
.weak cache_weak
.hidden cache_weak
auth_weak_pointer:.quad cache_weak@AUTH(da,0,addr)
.section .tdata,"awT",@progbits
.p2align 3
.globl tls
.hidden tls
.type tls,@tls_object
tls:.word 77
