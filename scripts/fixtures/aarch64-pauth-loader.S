// PAuthABI static startup contract: authenticated RELR precedes RELA.
// This is a test loader, not a substitute for an OS dynamic linker.
.arch armv8.3-a
.text
.p2align 2
.globl _start
.type _start,%function
_start:
    adrp x21, __image_base
    add x21, x21, :lo12:__image_base
    // The generated source supplies LINK_BASE (zero for ET_DYN).
    movz x9, #(LINK_BASE & 0xffff)
    movk x9, #((LINK_BASE >> 16) & 0xffff), lsl #16
    sub x21, x21, x9
.if LINK_BASE == 0
    cbz x21, .Lfail // PIE must actually exercise a nonzero load bias.
.else
    cbnz x21, .Lfail
.endif
    bl relocate_auth
    bl client_function
    mov x28, x0
    // Generated client checks use fixed expected schemas, independently of
    // the schema decoded by the loader. A wrong signature must fail AUT.
    // CHECKS
    sub sp, sp, #16
    strb w28, [sp]
    mov w9, #10
    strb w9, [sp, #1]
    mov x0, #1
    mov x1, sp
    mov x2, #2
    mov x8, #64
    svc #0
    mov x0, #0
    mov x8, #93
    svc #0
.Lfail:
    mov x0, #1
    mov x8, #93
    svc #0
.Lunsupported:
    mov x0, #99
    mov x8, #93
    svc #0

// x21 = load bias; all persistent loop registers are callee-saved.
relocate_auth:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    adrp x19, __auth_relr_start
    add x19, x19, :lo12:__auth_relr_start
    adrp x20, __auth_relr_end
    add x20, x20, :lo12:__auth_relr_end
    mov x27, #0
.Lrelr_next:
    cmp x19, x20
    b.hs .Lrela_begin
    ldr x25, [x19], #8
    tbnz x25, #0, .Lrelr_bitmap
    add x22, x25, x21
    bl relocate_packed_place
    add x27, x22, #8
    b .Lrelr_next
.Lrelr_bitmap:
    lsr x25, x25, #1
    mov x26, #63
.Lrelr_bit:
    mov x22, x27
    tbz x25, #0, .Lrelr_skip
    bl relocate_packed_place
.Lrelr_skip:
    add x27, x27, #8
    lsr x25, x25, #1
    subs x26, x26, #1
    b.ne .Lrelr_bit
    b .Lrelr_next
.Lrela_begin:
    adrp x19, __rela_start
    add x19, x19, :lo12:__rela_start
    adrp x20, __rela_end
    add x20, x20, :lo12:__rela_end
.Lrela_next:
    cmp x19, x20
    b.hs .Lreloc_done
    ldp x22, x25, [x19]
    ldr x24, [x19, #16]
    add x19, x19, #24
    add x22, x22, x21
    lsr x9, x25, #32
    cbnz x9, .Lunsupported
    mov w9, w25
    cmp w9, #1041
    b.eq .Lrelative
    cmp w9, #580
    b.eq .Labsolute
    cmp w9, #1044
    b.ne .Lunsupported
    add x0, x24, x21
    blr x0
    b .Lsign_rela
.Lrelative:
    add x0, x24, x21
    b .Lsign_rela
.Labsolute:
    mov x0, x24
.Lsign_rela:
    ldr x1, [x22]
    mov x2, x22
    bl sign_pointer
    str x0, [x22]
    b .Lrela_next
.Lreloc_done:
    ldp x29, x30, [sp], #16
    ret

// A packed addend occupies only the low signed32 bits of the place.
relocate_packed_place:
    stp x29, x30, [sp, #-16]!
    ldr x1, [x22]
    sxtw x0, w1
    add x0, x0, x21
    mov x2, x22
    bl sign_pointer
    str x0, [x22]
    ldp x29, x30, [sp], #16
    ret

// x0 = raw value, x1 = schema, x2 = place; x0 = signed value.
// Schema keys IA/IB/DA/DB are bits61:60, discriminator is bits47:32,
// address diversity is bit63. Reserved bits are intentionally ignored.
sign_pointer:
    ubfx x4, x1, #32, #16
    tbz x1, #63, .Lmodifier_ready
    cbz x4, .Lplace_modifier
    and x5, x2, #0x0000ffffffffffff
    orr x4, x5, x4, lsl #48
    b .Lmodifier_ready
.Lplace_modifier:
    mov x4, x2
.Lmodifier_ready:
    ubfx x3, x1, #60, #2
    cmp x3, #1
    b.eq .Lsign_ib
    cmp x3, #2
    b.eq .Lsign_da
    cmp x3, #3
    b.eq .Lsign_db
    pacia x0, x4
    ret
.Lsign_ib:
    pacib x0, x4
    ret
.Lsign_da:
    pacda x0, x4
    ret
.Lsign_db:
    pacdb x0, x4
    ret
