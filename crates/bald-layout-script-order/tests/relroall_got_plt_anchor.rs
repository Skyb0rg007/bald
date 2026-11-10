use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_script_order::insert_order;
use bald_layout_script_types::OutSecs;
use bald_script_decls::Insert;
use bald_script_sections::{Command, OutputSection, Sections};

/// Severity: valid link refused (category D), A34-RELROALL-01.
/// Reference: GNU ld 2.44 picks its `.got.plt`-less `-z now` scripts on
/// x86-64, i386, AArch64, RISC-V and LoongArch only for `-z relro` or
/// `-z separate-code`; `ld -z norelro -z now -z noseparate-code --verbose`
/// keeps the `.got.plt` statement (every output kind), so
/// `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got.plt;` links. With
/// separate code (x86's default) the statement is gone and GNU refuses.
/// Repro: `gcc w.c -Wl,-z,norelro,-z,now,-z,noseparate-code,-T,ins.ld` on
/// x86-64: GNU ld 2.44's program prints 13, bald as `ld` fails ".got.plt not
/// found for insert".
/// Offender: `crates/bald-layout-script-order/src/lib.rs` `insert_order`
/// (x86 refused `.got.plt` under `-z now` whatever `-z norelro` and
/// `-z separate-code` said; other targets ignored `-z separate-code`).
#[test]
fn a34_relroall_01_gnu_norelro_now_noseparate_code_keeps_got_plt_anchor() {
    for arch in [Arch::X86_64, Arch::X86, Arch::Aarch64, Arch::Riscv64] {
        for (norelro, separate, accepted) in [(true, false, true), (true, true, false), (false, false, false)] {
            let mut script = Sections::from_parsed(
                vec![Command::Output(Box::new(OutputSection { name: ".w".into(), ..Default::default() }))],
                vec![],
                vec![Insert { start: 0, end: 1, after: true, section: ".got.plt".into() }],
                vec![],
                vec![],
                vec![],
            );
            script.z.norelro = norelro;
            script.z.now = true;
            let mut outputs = OutSecs::default();
            let got_plt = outputs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            let w = outputs.get_script_sec(b".w", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 0);
            let data = outputs.get_sec(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            let mut order = vec![got_plt, data, w];
            let result = insert_order(&script, (arch, separate), &outputs.secs, &mut order);
            assert_eq!(result.is_ok(), accepted, "{arch:?} norelro={norelro} separate={separate}: {result:?}");
            if accepted {
                assert_eq!(order, vec![got_plt, w, data], "{arch:?}");
            }
        }
    }
}
