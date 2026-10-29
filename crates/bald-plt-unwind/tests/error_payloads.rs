use bald_address_domains::{FileOffset, Lma};
use bald_eh_frame_policy::Input;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::EhFrames;
use bald_layout_types::PltSections;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_plt_unwind_types::Hints;

fn section(name: &[u8], size: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags: SHF_ALLOC | SHF_EXECINSTR,
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 8,
        size,
        entsize: 0,
        addr: 0x1000,
        lma: Lma::new(0x1000),
        offset: FileOffset::new(0),
        rank: 0,
        mbind_node: 0,
        inputs: HostedInputs::NONE,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    }
}

fn plt() -> PltSections {
    PltSections {
        code: OutputSectionId::from_u32(0),
        got: OutputSectionId::from_u32(0),
        relocations: OutputSectionId::from_u32(0),
        header_size: 16,
        entry_size: 16,
        ibt: false,
        pac: false,
        retpoline: false,
        thumb: false,
    }
}

#[test]
fn overflowing_attach_keeps_its_literal_error_payload() {
    let mut eh = EhFrames {
        input: Input::Gnu,
        size: u64::MAX,
        ..Default::default()
    };
    // CIE offsets are generated internally; a reused-CIE constructor is no
    // longer public. Exercise the actual checked construction boundary instead.
    let error = bald_plt_unwind::attach(
        &mut eh,
        plt(),
        &[section(b".plt", 32)],
        (Arch::X86_64, &[], Hints::NONE),
    )
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<&str>(),
        Some(&"generated PLT unwind size overflows")
    );
    assert_eq!(error.chain().count(), 1);
    assert!(error.source().is_none());
    assert!(eh.generated.is_none());
}

#[test]
fn missing_output_keeps_its_literal_payload_and_no_header_rows() {
    let sections = [section(b".plt", 32)];
    let mut eh = EhFrames {
        input: Input::Gnu,
        size: 4,
        ..Default::default()
    };
    bald_plt_unwind::attach(&mut eh, plt(), &sections, (Arch::X86_64, &[], Hints::NONE)).unwrap();
    let output = section(b".eh_frame", eh.size);
    let mut rows = Vec::new();
    let error = bald_plt_unwind::write(&mut [], &eh, &output, &sections, &mut rows).unwrap_err();
    assert_eq!(
        error.downcast_ref::<&str>(),
        Some(&"PLT unwind records exceed output")
    );
    assert_eq!(error.chain().count(), 1);
    assert!(error.source().is_none());
    assert!(rows.is_empty());

    let mut bytes = vec![0; eh.size as usize];
    bald_plt_unwind::write(&mut bytes, &eh, &output, &sections, &mut rows).unwrap();
    assert_eq!(rows, [(sections[0].addr, output.addr + 24)]);
    assert_ne!(&bytes[..4], &[0; 4]);
}
