use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic;
use bald_elf_types::{Arch, PF_R, PF_W, PF_X, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::build_load_segments;

fn output(name: &[u8], flags: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags,
        sh_type: 1,
        size: 4,
        align: 1,
        entsize: 0,
        addr: 0,
        lma: Default::default(),
        offset: Default::default(),
        rank: 0,
        inputs: Default::default(),
        script_name_primary: true,
        script_command: None,
        mbind_node: 0,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}
fn grouping(readonly: &[u8], policy: (Magic, Arch, bool), starts: &[(String, u64)]) -> Vec<(u32, usize, usize)> {
    let sections = [
        output(b".text", SHF_ALLOC | SHF_EXECINSTR),
        output(readonly, SHF_ALLOC),
        output(b".bss", SHF_ALLOC | SHF_WRITE),
    ];
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
    let (segments, _) = build_load_segments(
        &Diagnostics::default(),
        &sections,
        &order,
        policy,
        false,
        4096,
        starts,
        (false, false, false),
        (false, None, true, policy.1.default_image_base()),
    );
    segments.iter().map(|s| (s.flags, s.first, s.last)).collect()
}
#[test]
fn ignored_empty_readonly_start_preserves_shared_code_and_readonly_load() {
    for readonly in [b".eh_frame".as_slice(), b".gcc_except_table"] {
        for arch in [Arch::X86, Arch::X86_64] {
            let policy = (Magic::Normal, arch, false);
            let plain = grouping(readonly, policy, &[]);
            let flagged = grouping(readonly, policy, &[(".rodata".into(), 0x20000003)]);
            assert_eq!(plain, [(PF_R | PF_X, 0, 1), (PF_R | PF_W, 2, 2)]);
            assert_eq!(flagged, plain, "{arch:?}/{readonly:?}");
        }
    }
}
#[test]
fn real_readonly_and_existing_arch_magic_headerless_policies_keep_explicit_splits() {
    let starts = [(".rodata".into(), 0x20000003)];
    for (readonly, policy) in [
        (b".rodata".as_slice(), (Magic::Normal, Arch::X86_64, false)),
        (b".gcc_except_table", (Magic::Normal, Arch::Aarch64, false)),
        (b".gcc_except_table", (Magic::NMagic, Arch::X86_64, false)),
        (b".gcc_except_table", (Magic::Normal, Arch::X86_64, true)),
    ] {
        assert_ne!(grouping(readonly, policy, &starts), grouping(readonly, policy, &[]));
    }
}
