use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_GROUP, SHF_MERGE, SHT_NOTE, SHT_PROGBITS};
use bald_section_class::{SectionClass, gc_source_header};

#[test]
fn compact_gc_sources_match_the_relocation_capacity_contract_after_name_caching() {
    for kind in [SHT_NOTE, SHT_PROGBITS] {
        for flags in [0, SHF_ALLOC, SHF_GROUP, SHF_ALLOC | SHF_GROUP, SHF_MERGE] {
            let header = Shdr {
                sh_type: kind,
                sh_flags: flags,
                sh_name: 0,
                sh_addr: 0,
                sh_offset: 0,
                sh_size: 0,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            };
            let class = SectionClass::of(&header);
            let expected = gc_source_header(&header);
            assert_eq!(class.gc_source(), expected);
            for name in [b".ordinary".as_slice(), b".init", b".eh_frame", b".sframe"] {
                assert_eq!(class.with_gc_name(name, &header).gc_source(), expected);
            }
            if kind == SHT_NOTE && flags == 0 {
                assert_eq!(class.gc_name(), Some((true, false, false)));
                assert_eq!(
                    class.with_gc_name(b".eh_frame", &header).gc_name(),
                    class.gc_name()
                );
            }
        }
    }
}
