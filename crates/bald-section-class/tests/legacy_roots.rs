use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHT_PROGBITS};
use bald_section_class::{SectionClass, is_pinned_for, keeps_pin_with_script};
use bytemuck::Zeroable;

#[test]
fn cached_legacy_prefix_candidates_are_filtered_by_personality() {
    let header = Shdr {
        sh_type: SHT_PROGBITS,
        sh_flags: SHF_ALLOC,
        ..Shdr::zeroed()
    };
    for name in [b".ctors_tab".as_slice(), b".dtorsfoo"] {
        let class = SectionClass::of(&header).with_gc_name(name, &header);
        assert_eq!(class.gc_name(), Some((true, false, false)));
        for builtin in [false, true] {
            assert!(keeps_pin_with_script(name, &header, true, builtin));
            assert!(!keeps_pin_with_script(name, &header, false, builtin));
        }
        assert!(is_pinned_for(name, &header, true));
        assert!(!is_pinned_for(name, &header, false));
    }
}
