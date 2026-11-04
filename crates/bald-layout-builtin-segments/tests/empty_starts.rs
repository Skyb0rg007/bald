use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
use bald_layout_builtin_segments::empty_starts;
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn output(name: &[u8], size: u64, flags: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags,
        size,
        sh_type: 1,
        align: 8,
        mbind_node: 0,
        script_command: None,
        entsize: 0,
        addr: 0,
        lma: Default::default(),
        offset: Default::default(),
        rank: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}
#[test]
fn empty_starts_follow_statements_and_skip_unmapped_empty_outputs() {
    let outputs = [
        output(b".text", 8, SHF_ALLOC | SHF_EXECINSTR),
        output(b".data", 0, SHF_ALLOC | SHF_WRITE),
        output(b".bss", 64, SHF_ALLOC | SHF_WRITE),
    ];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(2)];
    assert_eq!(empty_starts(&[(".data".into(), 0x20000000)], &outputs, &order), [(1, 0x20000000)]);
    for starts in [
        [(".rodata".into(), 0x10000000), (".data".into(), 0x20000000)],
        [(".data".into(), 0x20000000), (".rodata".into(), 0x10000000)],
    ] {
        assert_eq!(empty_starts(&starts, &outputs, &order), [(1, 0x20000000)]);
    }
    assert!(empty_starts(&[(".data".into(), 3)], &outputs, &order[..1]).is_empty());
}
#[test]
fn real_sections_and_readonly_successors_preserve_statement_order() {
    let outputs = [
        output(b".eh_frame", 8, SHF_ALLOC),
        output(b".data", 8, SHF_ALLOC | SHF_WRITE),
        output(b".bss", 64, SHF_ALLOC | SHF_WRITE),
    ];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
    assert!(empty_starts(&[(".data".into(), 3)], &outputs, &order).is_empty());
    assert_eq!(empty_starts(&[(".rodata".into(), 3)], &outputs, &order), [(0, 3)]);
    assert!(empty_starts(&[(".custom".into(), 3)], &outputs, &order).is_empty());
}
