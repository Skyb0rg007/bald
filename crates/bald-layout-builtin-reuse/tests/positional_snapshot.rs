use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic;
use bald_elf_types::Arch;
use bald_layout_builtin_reuse::{SnapshotOptions, positional_snapshot};
use bald_layout_control::LayoutControl;
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn section(name: &[u8], flags: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 16,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}
fn options<'a>(
    control: &'a LayoutControl,
    starts: &'a [(String, u64)],
    relro: bool,
) -> SnapshotOptions<'a> {
    SnapshotOptions {
        minimum_headers: 0,
        lld: false,
        arch: Arch::X86_64,
        control,
        section_start: starts,
        magic: Magic::Normal,
        rosegment: true,
        execute_only: false,
        now: false,
        headerless: false,
        relro,
        dynamic: false,
        base: 0x400000,
        page: 4096,
        extra_phdrs: 1,
        relro_phdr: false,
    }
}
#[test]
fn default_code_and_data_keep_their_ordinary_page_separation() {
    let mut sections = [section(b".text", 6), section(b".data", 3)];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    let policy = LayoutControl::default();
    let snapshot = positional_snapshot(
        &Diagnostics::default(),
        &mut sections,
        &order,
        options(&policy, &[], false),
    )
    .unwrap();
    assert_eq!(sections[0].addr, 0x401000);
    assert_eq!(sections[1].addr, 0x402000);
    assert!(
        sections
            .iter()
            .all(|section| section.addr == section.lma.get())
    );
    assert_eq!(snapshot.headers_size, 64 + 4 * 56);
    assert_eq!(snapshot.relro, None);
}
#[test]
fn section_start_and_default_relro_are_available_to_positional_convergence() {
    let order = [
        OutputSectionId::from_u32(0),
        OutputSectionId::from_u32(1),
        OutputSectionId::from_u32(2),
    ];
    let policy = LayoutControl::default();
    let starts = [(".text".to_owned(), 0x700000)];
    let initial = [
        section(b".text", 6),
        section(b".data.rel.ro", 3),
        section(b".data", 3),
    ];
    let mut ordinary = initial.clone();
    let plain = positional_snapshot(
        &Diagnostics::default(),
        &mut ordinary,
        &order,
        options(&policy, &starts, false),
    )
    .unwrap();
    let mut protected = initial;
    let relro = positional_snapshot(
        &Diagnostics::default(),
        &mut protected,
        &order,
        options(&policy, &starts, true),
    )
    .unwrap();
    assert_eq!(ordinary[0].addr, 0x700000);
    assert_eq!(protected[0].addr, 0x700000);
    let (start, end) = relro.relro.unwrap();
    assert_eq!(start, protected[1].addr);
    assert!(end >= start + protected[1].size);
    assert_eq!(relro.headers_size, plain.headers_size + 56);
}

#[test]
fn growing_program_headers_reflows_the_default_prefix() {
    let policy = LayoutControl::default();
    let mut opts = options(&policy, &[], false);
    opts.base = 0;
    let mut sections = [section(b".hash", 2), section(b".text", 6)];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1)];
    let first = positional_snapshot(&Diagnostics::default(), &mut sections, &order, opts).unwrap();
    let address = sections[0].addr;
    opts.minimum_headers = first.headers_size + 56;
    let next = positional_snapshot(&Diagnostics::default(), &mut sections, &order, opts).unwrap();
    assert_eq!(next.headers_size, opts.minimum_headers);
    assert_eq!(sections[0].addr, address + 56);
    assert_eq!(sections[1].addr, 4096);
}
