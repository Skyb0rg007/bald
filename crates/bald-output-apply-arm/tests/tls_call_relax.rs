//! A34-TLSLAYOUT-07: what a TLS descriptor call relaxed to local-exec
//! becomes on cores without Thumb-2.

use bald_elf_arm::R_ARM_THM_TLS_CALL;
use bald_output_apply_arm::{ApplyInput, TlsDesc, apply};

fn relaxed_thumb_call(cpu_arch: u64) -> [u8; 4] {
    // `blx v(tlscall)` as GAS writes it.
    let mut dst = [0xff, 0xf7, 0xfe, 0xef];
    let input = ApplyInput {
        static_base: 0,
        offset: 0,
        rtype: R_ARM_THM_TLS_CALL,
        symbol: 0x2_0010,
        addend: 0,
        place: 0x1_0000,
        thread_pointer: 0x2_0000,
        tls_block: 0x2_0008,
        got: 0,
        got_slot: None,
        tls_desc: TlsDesc::Local,
        undef_weak: false,
        thumb_target: false,
        plt_entry: false,
        thunk: None,
        symbolic: false,
        fix_v4bx: false,
        v4bx_interworking: false,
        cpu_arch,
        no_blx: false,
        lld: false,
    };
    apply::<false>(&mut dst, input, &|msg| anyhow::anyhow!("{msg}")).unwrap();
    dst
}

/// Severity: wrong-output (runtime crash: SIGILL on ARMv5TE/ARMv6 Thumb).
/// Reference: GNU ld (elf32-arm.c `elf32_arm_final_link_relocate`, TLS
/// descriptor relaxation) replaces a relaxed `R_ARM_THM_TLS_CALL` `blx`
/// with two 16-bit NOPs (`bf00 bf00`) unless the output may use Thumb-2,
/// and with `nop.w` only for ARMv7 and later: GNU ld 2.44 writes
/// `bf00 bf00` for `.arch armv5te`/`armv6` (and attribute-less) objects.
/// Repro: a Thumb `ldr r0, 1f; blx v(tlscall)` / `.word v(tlsdesc) + ...`
/// sequence against a local `.tdata` variable in a `.arch armv6` object,
/// static `ld`: bald writes `nop.w` (`f3af 8000`), a Thumb-2 instruction, so
/// the program dies with SIGILL under `qemu-arm -cpu arm1136` while GNU
/// ld's output runs.
/// Offending function: crates/bald-output-apply-arm/src/lib.rs `apply`
/// (`R_ARM_THM_TLS_CALL` / `TlsDesc::Local` arm writes `THUMB_NOP_W`
/// without checking `has_thumb2(cpu_arch)`).
#[test]
fn a34_tlslayout_07_relaxed_thumb_tls_call_uses_16_bit_nops_before_thumb2() {
    // Tag_CPU_arch 6 is ARMv6, 4 ARMv5TE; 10 (ARMv7) has Thumb-2.
    assert_eq!(relaxed_thumb_call(6), [0x00, 0xbf, 0x00, 0xbf], "ARMv6: two 16-bit NOPs (GNU ld: bf00 bf00)");
    assert_eq!(relaxed_thumb_call(4), [0x00, 0xbf, 0x00, 0xbf], "ARMv5TE: two 16-bit NOPs");
    assert_eq!(relaxed_thumb_call(10), [0xaf, 0xf3, 0x00, 0x80], "ARMv7: nop.w");
}
