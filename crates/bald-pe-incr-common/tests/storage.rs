use bald_pe_incr_common::{Allocation, Arena, Span, storage::clear};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::OutputState;
use bald_pe_incr_tables::headers::{Headers, SectionHeader};
fn output() -> OutputState {
    OutputState {
        name: b".text".to_vec(),
        chars: 0x60000020,
        rva: 4096,
        file_off: 512,
        size: 8192,
        reserve: (0, 8192),
        cursor: 8192,
    }
}
fn headers(raw: u32) -> Headers {
    Headers {
        machine: 0x8664,
        pe32: false,
        optional: 128,
        section_alignment: 4096,
        file_alignment: 512,
        dll_characteristics: 0,
        sections: vec![SectionHeader {
            at: 256,
            name: *b".text\0\0\0",
            virtual_size: 8192,
            rva: 4096,
            raw_offset: 512,
            raw_size: raw,
        }],
    }
}
fn allocation(size: u64) -> Allocation {
    Allocation {
        arena: Arena {
            output: 0,
            offset: 64,
            capacity: 4096,
            alignment: 64,
        },
        rva: 4160,
        size,
    }
}
#[test]
fn clears_only_growth_in_owned_executable_padding() {
    let mut base = vec![0xcc; 8704];
    base[576..640].fill(0);
    let mut image = Image::new(&base);
    clear(
        &output(),
        &headers(8192),
        &mut image,
        allocation(4096),
        Some(Span {
            rva: 4160,
            output: 0,
            size: 64,
        }),
    )
    .unwrap();
    assert!(image.read(0, 576).unwrap().iter().all(|&b| b == 0xcc));
    assert!(image.read(576, 4096).unwrap().iter().all(|&b| b == 0));
    assert!(image.read(4672, 4032).unwrap().iter().all(|&b| b == 0xcc));
}
#[test]
fn unchanged_and_virtual_common_need_no_physical_writes() {
    let base = vec![0; 8704];
    let mut image = Image::new(&base);
    clear(
        &output(),
        &headers(8192),
        &mut image,
        allocation(64),
        Some(Span {
            rva: 4160,
            output: 0,
            size: 64,
        }),
    )
    .unwrap();
    assert!(image.into_writes().0.is_empty());
    let mut image = Image::new(&[]);
    clear(&output(), &headers(0), &mut image, allocation(4096), None).unwrap();
    assert!(image.into_writes().0.is_empty());
}
#[test]
fn missing_or_foreign_backing_cannot_touch_neighboring_data() {
    let base = vec![0xcc; 8704];
    let mut image = Image::new(&base);
    let mut foreign = output();
    foreign.file_off += 512;
    assert!(clear(&foreign, &headers(8192), &mut image, allocation(64), None).is_err());
    assert!(image.into_writes().0.is_empty());
}

#[test]
fn mixed_common_growth_zeros_only_the_owned_initialized_prefix() {
    let base = vec![0xcc; 8704];
    let mut image = Image::new(&base);
    clear(&output(), &headers(512), &mut image, allocation(4096), None).unwrap();
    assert!(image.read(512, 64).unwrap().iter().all(|&b| b == 0xcc));
    assert!(image.read(576, 448).unwrap().iter().all(|&b| b == 0));
    assert!(image.read(1024, 7680).unwrap().iter().all(|&b| b == 0xcc));
}
