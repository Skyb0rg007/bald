//! Optional-header aggregates for unusual COFF section flags, against
//! lld-link 23.1.1.

use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_write_headers::{
    CoffOptions, HeaderInputs, HeaderOptions, OptionalHeaderOptions, pe_offset_for, write_headers,
};
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;

fn section(name: &[u8], chars: u32, rva: u64, size: u64, file_off: u64) -> OutSec {
    OutSec { name: name.to_vec(), chars, align: 16, size, rva, file_off, has_raw: true, initialized_size: None }
}

/// `(SizeOfCode, SizeOfInitializedData)` of an lld-link image of `sections`
/// (the first one is `.text`).
fn code_and_initialized_sizes(sections: &[OutSec]) -> (u32, u32) {
    let options = HeaderOptions {
        gnu_ld: false,
        coff: CoffOptions {
            timestamp: 0,
            machine: 0x8664,
            large_address_aware: true,
            dll: false,
            fixed: false,
            characteristics: 0,
        },
        optional: OptionalHeaderOptions {
            guard_cf: false,
            dynamic_base: true,
            nx_compat: true,
            high_entropy_va: true,
            dll_characteristics: 0,
            image_base: 0x1_4000_0000,
            subsystem: 3,
            file_alignment: 0x200,
            section_alignment: 0x1000,
            stack_reserve: 0x10_0000,
            stack_commit: 0x1000,
            heap_reserve: 0x10_0000,
            heap_commit: 0x1000,
            os_version: (6, 0),
            image_version: (0, 0),
            subsystem_version: (6, 0),
        },
    };
    let order: Vec<_> = (0..sections.len()).map(OutputSectionId::from_usize_unchecked).collect();
    let mut file = vec![0u8; 0x400 + 0x200 * sections.len()];
    let inputs = HeaderInputs {
        options,
        dos_stub: None,
        output_sections: sections,
        section_order: &order,
        statement_only: &[],
        text_section: Some(order[0]),
        entry_rva: 0x1000,
        image_end: 0x1000 * (sections.len() as u64 + 1),
        headers_size: 0x400,
        reloc_rva: 0,
        reloc_size: 0,
        import_dirs: [0; 4],
        exception_dir: [0; 2],
        export_dir: [0; 2],
        tls_dir: [0; 2],
        debug_dir: [0; 2],
        delay_dir: [0; 2],
        load_config_dir: [0; 2],
        resource_dir: [0; 2],
    };
    write_headers(&mut file, &inputs).unwrap();
    let optional = pe_offset_for(None, false) + 24;
    let field = |at: usize| Le::get_at::<u32>(&file, optional + at);
    (field(4), field(8))
}

/// LLD's `getSizeOfInitializedData` sums the raw size of every section
/// flagged `IMAGE_SCN_CNT_INITIALIZED_DATA`, code or not, and nothing else;
/// `SizeOfCode` is `.text`'s raw size.
#[test]
fn a34_coffin_03_lld_initialized_data_size_follows_the_section_flag() {
    let text_init = section(b".text", 0x6050_0060, 0x1000, 1, 0x400);
    assert_eq!(code_and_initialized_sizes(&[text_init]), (0x200, 0x200));
    let text = || section(b".text", 0x6050_0020, 0x1000, 1, 0x400);
    let other_code = section(b".foo", 0x6050_0060, 0x2000, 1, 0x600);
    assert_eq!(code_and_initialized_sizes(&[text(), other_code]), (0x200, 0x200));
    let flagless = section(b".foo", 0, 0x2000, 8, 0x600);
    assert_eq!(code_and_initialized_sizes(&[text(), flagless]), (0x200, 0));
}
