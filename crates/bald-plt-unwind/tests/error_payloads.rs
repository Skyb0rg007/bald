mod support;

use bald_eh_frame_policy::Input;
use bald_elf_types::Arch;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::EhFrames;
use bald_plt_unwind_types::Hints;
use support::plt;

fn section(name: &[u8], size: u64) -> OutputSection {
    OutputSection { align: 8, ..support::section(name, 0x1000, size) }
}

#[test]
fn overflowing_attach_keeps_its_literal_error_payload() {
    let mut eh = EhFrames { input: Input::Gnu, size: u64::MAX, ..Default::default() };
    let error =
        bald_plt_unwind::attach(&mut eh, plt(), &[section(b".plt", 32)], (Arch::X86_64, &[], Hints::NONE)).unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"generated PLT unwind size overflows"));
    assert_eq!(error.chain().count(), 1);
    assert!(error.source().is_none());
    assert!(eh.generated.is_none());
}

#[test]
fn missing_output_keeps_its_literal_payload_and_no_header_rows() {
    let sections = [section(b".plt", 32)];
    let mut eh = EhFrames { input: Input::Gnu, size: 4, ..Default::default() };
    bald_plt_unwind::attach(&mut eh, plt(), &sections, (Arch::X86_64, &[], Hints::NONE)).unwrap();
    let output = section(b".eh_frame", eh.size);
    let mut rows = Vec::new();
    let error = bald_plt_unwind::write(&mut [], &eh, &output, &sections, &mut rows).unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"PLT unwind records exceed output"));
    assert_eq!(error.chain().count(), 1);
    assert!(error.source().is_none());
    assert!(rows.is_empty());

    let mut bytes = vec![0; eh.size as usize];
    bald_plt_unwind::write(&mut bytes, &eh, &output, &sections, &mut rows).unwrap();
    assert_eq!(rows, [(sections[0].addr, output.addr + 24)]);
    assert_ne!(&bytes[..4], &[0; 4]);
}
