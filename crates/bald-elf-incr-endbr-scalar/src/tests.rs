use super::nonallocated;
use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHT_NOBITS, SHT_PROGBITS};

fn section(offset: u64, size: u64, flags: u64) -> Shdr {
    Shdr {
        sh_offset: offset,
        sh_size: size,
        sh_flags: flags,
        sh_type: SHT_PROGBITS,
        sh_name: 0,
        sh_addr: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    }
}

#[test]
fn full_field_coverage_excludes_allocated_aliases_and_boundary_crossings() {
    let debug = section(32, 16, 0);
    assert!(nonallocated(&[debug], 32, 8));
    assert!(nonallocated(&[debug], 40, 8));
    assert!(!nonallocated(&[debug], 41, 8));
    assert!(!nonallocated(&[debug], 31, 8));
    assert!(!nonallocated(&[debug, section(39, 1, SHF_ALLOC)], 32, 8));
    assert!(!nonallocated(&[section(39, 1, SHF_ALLOC), debug], 32, 8));
    assert!(nonallocated(&[debug, section(40, 1, SHF_ALLOC)], 32, 8));
    assert!(nonallocated(&[debug, section(31, 1, SHF_ALLOC)], 32, 8));
}

#[test]
fn nobits_and_overflow_cannot_prove_a_physical_field() {
    let mut zero = section(32, 16, 0);
    zero.sh_type = SHT_NOBITS;
    assert!(!nonallocated(&[zero], 32, 8));
    assert!(!nonallocated(&[section(u64::MAX, 8, 0)], u64::MAX, 8));
    assert!(!nonallocated(
        &[section(u64::MAX, 8, 0), section(32, 16, 0)],
        32,
        8
    ));
    assert!(!nonallocated(&[], 32, 8));
}
