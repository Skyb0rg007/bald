// A static PAuthABI startup carrier: consume standard dynamic signing records
// before executing code that authenticates pointers. No patched loader is used.
.arch armv8.3-a
.text
.globl _start
_start:
 // Derive the load bias for the fixed-link-address and static-PIE carriers.
 adr x26, _start
 mov x27, #0x400000
 sub x26, x26, x27
 adr x19, __auth_relr_begin
 adr x20, __auth_relr_end
 mov x27, #0
.Lpacked_next:
 cmp x19, x20
 b.eq .Lrela_begin
 ldr x25, [x19], #8
 tbnz x25, #0, .Lpacked_bitmap
 add x21, x25, x26
 ldr x23, [x21]
 sxtw x22, w23
 add x22, x22, x26
 bl sign_one
 str x22, [x21]
 add x27, x21, #8
 b .Lpacked_next
.Lpacked_bitmap:
 lsr x28, x25, #1
 mov x21, x27
.Lpacked_bit:
 cbz x28, .Lpacked_done
 tbz x28, #0, .Lpacked_skip
 ldr x23, [x21]
 sxtw x22, w23
 add x22, x22, x26
 bl sign_one
 str x22, [x21]
.Lpacked_skip:
 lsr x28, x28, #1
 add x21, x21, #8
 b .Lpacked_bit
.Lpacked_done:
 add x27, x27, #504
 b .Lpacked_next
.Lrela_begin:
 adr x19, __sign_begin
 adr x20, __sign_end
1:
 cmp x19, x20
 b.eq signed
 ldr x21, [x19]
 add x21, x21, x26
 ldr w24, [x19, #8]
 ldr x22, [x19, #16]
 cmp w24, #1043
 b.eq descriptor
 cmp w24, #580 // STN_UNDEF + addend is a fixed absolute target.
 b.eq 2f
 add x22, x22, x26
 cmp w24, #1044
 b.ne 2f
 blr x22
 mov x22, x0
2:
 ldr x23, [x21]
 bl sign_one
 str x22, [x21]
 b next
descriptor:
 adr x22, tls_resolver
 ldr x23, [x21]
 bl sign_one
 str x22, [x21]
 add x21, x21, #8
 ldr x22, [x19, #16]
 add x22, x22, #16 // AArch64 TCB precedes the module's TLS block.
 ldr x23, [x21]
 bl sign_one
 str x22, [x21]
next:
 add x19, x19, #24
 b 1b
sign_one:
 ubfx x17, x23, #32, #16
 tbz x23, #63, 3f
 mov x18, x17
 mov x17, x21
 bfi x17, x18, #48, #16
3:
 ubfx x18, x23, #60, #2
 cmp x18, #1
 b.eq 4f
 cmp x18, #2
 b.eq 5f
 cmp x18, #3
 b.eq 6f
 pacia x22, x17
 ret
4: pacib x22, x17
 ret
5: pacda x22, x17
 ret
6: pacdb x22, x17
 ret
signed:
 adr x9, ptr_absolute
 ldr x0, [x9]
 mov x1, x9
 mov x2, #1234
 bfi x1, x2, #48, #16
 autda x0, x1
 mov x1, #4667
 cmp x0, x1
 b.ne fail
 adrp x9, :got_auth:absolute
 add x9, x9, :got_auth_lo12:absolute
 ldr x0, [x9]
 autda x0, x9
 mov x1, #4660
 cmp x0, x1
 b.ne fail
 adr x9, weak_zero
 ldr x0, [x9]
 cbnz x0, fail
 adr x9, weak_addend
 ldr x0, [x9]
 cbnz x0, fail // Undefined weak signing is nullptr, irrespective of addend37.
 adrp x9, :got_auth:weak_target
 ldr x0, [x9, :got_auth_lo12:weak_target]
 cbnz x0, fail
 adr x9, ptr_da
 ldr x0, [x9]
 mov x1, #42
 autda x0, x1
 ldr x0, [x0]
 cmp x0, #1234
 b.ne fail
 adr x9, ptr_db
 ldr x0, [x9]
 mov x1, x9
 mov x2, #65535
 bfi x1, x2, #48, #16
 autdb x0, x1
 ldr x0, [x0]
 cmp x0, #1234
 b.ne fail
 adr x9, ptr_ia
 ldr x0, [x9]
 autia x0, x9
 blr x0
 cmp x0, #42
 b.ne fail
 adr x9, ptr_ib
 ldr x0, [x9]
 mov x1, #1234
 autib x0, x1
 blr x0
 cmp x0, #42
 b.ne fail
 adrp x9, :got_auth:value
 add x9, x9, :got_auth_lo12:value
 ldr x0, [x9]
 autda x0, x9
 ldr x0, [x0]
 cmp x0, #1234
 b.ne fail
 adrp x9, :got_auth:target
 add x9, x9, :got_auth_lo12:target
 ldr x0, [x9]
 autia x0, x9
 blr x0
 cmp x0, #42
 b.ne fail
 adr x9, ptr_choose
 ldr x0, [x9]
 autia x0, x9
 blr x0
 cmp x0, #42
 b.ne fail
 adrp x9, :got_auth:choose
 add x9, x9, :got_auth_lo12:choose
 ldr x0, [x9]
 autia x0, x9
 blr x0
 cmp x0, #42
 b.ne fail
 adr x9, resolver_runs
 ldr x0, [x9]
 cmp x0, #2
 b.ne fail
 adr x9, __tls_image
 sub x9, x9, #16
 msr tpidr_el0, x9
 adrp x0, :tlsdesc_auth:tls
 ldr x1, [x0, :tlsdesc_auth_lo12:tls]
 add x0, x0, :tlsdesc_auth_lo12:tls
 blraa x1, x0
 mrs x1, tpidr_el0
 ldr w0, [x1, x0]
 cmp w0, #77
 b.ne fail
 mov x0, #0
 b exit
fail:
 mov x0, #1
exit:
 mov x8, #93
 svc #0
.type target,@function
target:
 mov x0, #42
 ret
.type choose,@gnu_indirect_function
choose:
 adr x9, resolver_runs
 ldr x10, [x9]
 add x10, x10, #1
 str x10, [x9]
 adr x0, target
 ret
tls_resolver:
 stp x1, x2, [sp, #-16]!
 ldr x1, [x0, #8]
 add x2, x0, #8
 autda x1, x2
 mov x0, x1
 ldp x1, x2, [sp], #16
 ret
.data
.p2align 3
value: .quad 1234
resolver_runs: .quad 0
ptr_da: .quad value@AUTH(da,42)
ptr_db: .quad value@AUTH(db,65535,addr)
ptr_ia: .quad target@AUTH(ia,0,addr)
ptr_ib: .quad target@AUTH(ib,1234)
ptr_choose: .quad choose@AUTH(ia,0,addr)
.section .tdata,"awT",@progbits
.p2align 3
.type tls,@tls_object
tls: .word 77

.weak weak_target
.hidden weak_target
.data
.p2align 3
ptr_absolute: .quad absolute+7@AUTH(da,1234,addr)
weak_zero: .quad weak_target@AUTH(db,65535,addr)
weak_addend: .quad weak_target+37@AUTH(ib,1234)
