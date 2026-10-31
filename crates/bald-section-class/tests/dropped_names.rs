use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHT_PROGBITS};
use bald_section_class::features::{SectionFeatures, excluded};

#[test]
fn dropped_names_publish_the_same_summary_as_the_reference_check() {
    for (name, allocated_dropped) in [
        (b".gnu.warning.foo\0".as_slice(), true),
        (b".gnu.warning\0", true),
        (b".gnu_debuglink\0", false),
    ] {
        for alloc in [0, SHF_ALLOC] {
            let mut header: Shdr = bytemuck::Zeroable::zeroed();
            header.sh_type = SHT_PROGBITS;
            header.sh_flags = alloc;
            let mut features = SectionFeatures::default();
            features.observe(&header, name);
            features = features.with_gnu_names(&header, name, allocated_dropped);
            let dropped = alloc == 0 || allocated_dropped;
            assert_eq!(excluded(&header, name, false), dropped);
            assert_eq!(features.has_excluded(false), dropped);
            assert!(!excluded(&header, name, true));
            header.sh_flags |= SHF_EXCLUDE;
            assert!(excluded(&header, name, true));
        }
    }
}
