use bald_pe_write_headers::{
    CoffOptions, HeaderInputs, HeaderOptions, OptionalHeaderOptions, pe_offset_for, write_headers,
};
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;

fn section(name: &[u8], chars: u32, rva: u64, size: u64, file_off: u64, has_raw: bool) -> OutSec {
    OutSec { name: name.to_vec(), chars, align: 16, size, rva, file_off, has_raw, initialized_size: None }
}

fn uninitialized_size(gnu_ld: bool) -> u32 {
    let options = HeaderOptions {
        gnu_ld,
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
    let sections = [
        section(b".text", 0x6000_0020, 0x1000, 1, 0x400, true),
        section(b".zz", 0xC000_0080, 0x2000, 0x10, 0, false),
        section(b".bss", 0xC000_0080, 0x3000, 0x300, 0, false),
    ];
    let order: Vec<_> = (0..sections.len()).map(OutputSectionId::from_usize_unchecked).collect();
    let mut file = vec![0u8; 0x600];
    let inputs = HeaderInputs {
        options,
        dos_stub: None,
        output_sections: &sections,
        section_order: &order,
        statement_only: &[],
        text_section: Some(order[0]),
        entry_rva: 0x1000,
        image_end: 0x4000,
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
    let optional = pe_offset_for(None, gnu_ld) + 24;
    u32::from_le_bytes(file[optional + 12..optional + 16].try_into().unwrap())
}

/// Severity: wrong-output (optional-header field). LLD's `Writer::writeHeader`
/// (lld-link and the `ld.lld` MinGW driver, LLD 18 and 23) sets
/// `SizeOfCode` and `SizeOfInitializedData` but never
/// `SizeOfUninitializedData`, which stays 0 whatever uninitialized output
/// sections the image has. Repro: an object with a custom `"bw"` section
/// `.zz` (0x10 bytes) and `.bss` linked with `/section:.data,s` (so `.bss`
/// stays a section of its own) -> LLD 23 `SizeOfUninitializedData: 0`, bald
/// 1536 (each section's file-aligned virtual size); without `/section` bald
/// still writes 512 for `.zz`. GNU ld does count them (bald's GNU personality
/// keeps that). Offending code: `write_headers_inner`,
/// crates/bald-pe-write-headers/src/lib.rs (the `size_uninit` aggregate).
#[test]
fn lld_leaves_size_of_uninitialized_data_zero() {
    assert_eq!(uninitialized_size(false), 0);
    assert_eq!(uninitialized_size(true), 0x600, "GNU ld sums the file-aligned virtual sizes");
}
