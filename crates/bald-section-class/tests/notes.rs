use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHF_GROUP, SHT_NOTE, SHT_PROGBITS};
use bald_section_class::{SectionClass, gc_source_header, is_pinned_for};
use bytemuck::Zeroable;

#[test]
fn note_graph_candidates_preserve_alloc_group_and_exclude_policy() {
    for alloc in [false, true] {
        for grouped in [false, true] {
            for excluded in [false, true] {
                let flags = (u64::from(alloc) * SHF_ALLOC)
                    | (u64::from(grouped) * SHF_GROUP)
                    | (u64::from(excluded) * SHF_EXCLUDE);
                for kind in [SHT_NOTE, SHT_PROGBITS] {
                    let header = Shdr {
                        sh_type: kind,
                        sh_flags: flags,
                        ..Shdr::zeroed()
                    };
                    let note = kind == SHT_NOTE && !grouped;
                    let class = SectionClass::of(&header);
                    assert_eq!(class.alloc(), alloc);
                    assert_eq!(class.gc_source(), alloc || note);
                    assert_eq!(class.gc_graph(), alloc || note);
                    assert_eq!(class.gc_candidate(&header), alloc || note);
                    assert_eq!(gc_source_header(&header), alloc || note);
                    if class.gc_candidate(&header) {
                        let named = class.with_gc_name(b".custom", &header);
                        assert_eq!(named.gc_name(), Some((note, false, false)));
                        assert_eq!(named.gc_source(), alloc || note);
                    }
                    for lld in [false, true] {
                        assert_eq!(
                            is_pinned_for(b".custom", &header, lld),
                            note && !excluded && (!lld || alloc)
                        );
                    }
                }
            }
        }
    }
}
