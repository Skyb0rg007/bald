.text
.globl helper
.seh_proc helper
helper:
 stp x29, x30, [sp, #-224]!
 .seh_save_fplr_x 224
 mov x29, sp
 .seh_set_fp
 .seh_endprologue
 .inst 0xa90107e0
 .inst 0xa9020fe2
 .inst 0xa90317e4
 .inst 0xa9041fe6
 .inst 0xf9002be8
 .inst 0xad0307e0
 .inst 0xad040fe2
 .inst 0xad0517e4
 .inst 0xad061fe6
 .inst 0xaa1103e1
 .inst 0x90000000
 .inst 0x91000000
 .inst 0x90000002
 .inst 0x91000042
 .inst 0xd63f0040
 .inst 0xaa0003f0
 .inst 0xad461fe6
 .inst 0xad4517e4
 .inst 0xad440fe2
 .inst 0xad4307e0
 .inst 0xf9402be8
 .inst 0xa9441fe6
 .inst 0xa94317e4
 .inst 0xa9420fe2
 .inst 0xa94107e0
.seh_startepilogue
 ldp x29, x30, [sp], #224
 .seh_save_fplr_x 224
 br x16
 .seh_nop
 .seh_endepilogue
 .seh_endproc
