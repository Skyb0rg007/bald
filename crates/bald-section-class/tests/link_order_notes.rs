use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_LINK_ORDER, SHT_NOTE};
use bald_section_class::{SHF_GNU_RETAIN, SectionClass, is_pinned_for, keeps_pin_with_script};
use bytemuck::Zeroable;

#[test]
fn link_order_notes_are_graph_sources_but_not_implicit_roots() {
    for allocated in [0, SHF_ALLOC] {
        let mut header = Shdr {
            sh_type: SHT_NOTE,
            sh_flags: allocated | SHF_LINK_ORDER,
            ..Shdr::zeroed()
        };
        let class = SectionClass::of(&header).with_gc_name(b".note.x", &header);
        assert!(class.gc_graph());
        assert!(class.gc_candidate(&header));
        for lld in [false, true] {
            assert!(!is_pinned_for(b".note.x", &header, lld));
            for builtin in [false, true] {
                assert!(!keeps_pin_with_script(b".note.x", &header, lld, builtin));
            }
            header.sh_flags |= SHF_GNU_RETAIN;
            assert!(is_pinned_for(b".note.x", &header, lld));
            header.sh_flags &= !SHF_GNU_RETAIN;
        }
    }
}
