use bald_elf_abi::Phdr;
use bald_elf_reserved_symbols::headers::{Geometry, Policy};
use bald_elf_types::{Arch, PT_LOAD};
use bald_layout_placement::{Segment, ehdr_size};

#[test]
fn mapped_header_requires_complete_elf_header_and_honors_declared_table() {
    for arch in [Arch::X86, Arch::X86_64] {
        let mut segment = Segment {
            flags: 5,
            first: 0,
            last: 0,
            vaddr: 0x10000,
            paddr: 0x10000,
            offset: 0,
            filesz: ehdr_size(arch),
            memsz: 0x1000,
            align: 0x1000,
        };
        let address = |segments: &[Segment], raw, declared| {
            Policy::new(
                false,
                None,
                Geometry {
                    raw,
                    base: 0x400000,
                    arch,
                    segments,
                    declared,
                },
                false,
                false,
            )
            .address
        };
        assert_eq!(
            address(std::slice::from_ref(&segment), false, None),
            Some(0x10000)
        );
        assert_eq!(address(std::slice::from_ref(&segment), true, None), None);
        segment.filesz -= 1;
        assert_eq!(address(std::slice::from_ref(&segment), false, None), None);
        let phdr = Phdr {
            p_type: PT_LOAD,
            p_flags: 5,
            p_offset: 0,
            p_vaddr: 0x20000,
            p_paddr: 0x20000,
            p_filesz: ehdr_size(arch),
            p_memsz: 0x1000,
            p_align: 0x1000,
        };
        assert_eq!(
            address(&[], false, Some(std::slice::from_ref(&phdr))),
            Some(0x20000)
        );
        let note = Phdr { p_type: 4, ..phdr };
        assert_eq!(address(&[], false, Some(std::slice::from_ref(&note))), None);
    }
}
