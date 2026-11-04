use bald_args_elf::{ArmOptions, CallNop};
use bald_output_apply_types::options::RelocationOptions;

#[test]
fn pic_veneer_invalidates_relocation_policy_proofs() {
    let mut options = RelocationOptions {
        suppress_textrel: false,
        report_errors: false,
        lld: true,
        noinhibit_exec: false,
        arm: ArmOptions::default(),
        arm_cpu_arch: 23,
        x86_relax: true,
        x86_call_nop: CallNop::default(),
        pie: false,
        shared: false,
        dead_reloc: &[],
    };
    let ordinary = options.words();
    options.arm.pic_veneer = true;
    let pic = options.words();
    assert_eq!(ordinary[0], pic[0]);
    assert_eq!(ordinary[1] ^ pic[1], 1 << 21);
}
