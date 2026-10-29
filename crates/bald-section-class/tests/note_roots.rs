use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_GROUP, SHT_NOTE, SHT_PROGBITS};
use bald_section_class::{SectionClass, is_pinned_for};
use bytemuck::Zeroable;
#[test]
fn ungrouped_note_edges_root_code_only_under_the_matching_personality() {
    for alloc in [false, true] {
        for grouped in [false, true] {
            let header = Shdr {
                sh_type: SHT_NOTE,
                sh_flags: if alloc { SHF_ALLOC } else { 0 } | if grouped { SHF_GROUP } else { 0 },
                ..Shdr::zeroed()
            };
            let class = SectionClass::of(&header);
            assert_eq!(class.gc_candidate(&header), alloc || !grouped);
            let class = if class.gc_candidate(&header) {
                class.with_gc_name(b".custom", &header)
            } else {
                class
            };
            assert_eq!(class.gc_graph(), alloc || !grouped);
            assert_eq!(class.alloc(), alloc);
            assert_eq!(is_pinned_for(b".custom", &header, false), !grouped);
            assert_eq!(is_pinned_for(b".custom", &header, true), alloc && !grouped);
        }
    }
    let excluded = Shdr {
        sh_type: SHT_NOTE,
        sh_flags: bald_elf_types::SHF_EXCLUDE,
        ..Shdr::zeroed()
    };
    // Input graphs retain E-note edges for -r; final marking filters E pins.
    assert!(SectionClass::of(&excluded).gc_candidate(&excluded));
    assert!(SectionClass::of(&excluded).gc_graph());
    assert!(!is_pinned_for(b".custom", &excluded, false));
    let unallocated = Shdr {
        sh_type: SHT_NOTE,
        ..Shdr::zeroed()
    };
    assert!(SectionClass::of(&unallocated).gc_candidate(&unallocated));
    let data = Shdr {
        sh_type: SHT_PROGBITS,
        ..Shdr::zeroed()
    };
    assert!(!SectionClass::of(&data).gc_candidate(&data));
    assert!(!SectionClass::of(&data).gc_graph());
    // GNU keeps bases referenced by kept probe notes, not unused standalone data.
    assert!(!is_pinned_for(b".stapsdt.base", &data, false));
    assert!(!is_pinned_for(b".stapsdt.base", &data, true));
}
