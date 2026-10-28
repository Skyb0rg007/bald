use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::OutputState;
use bald_pe_incr_sections::backing::ensure;
use bald_pe_incr_tables::headers::{Headers, SectionHeader};

#[test]
fn initialized_growth_does_not_materialize_a_two_gigabyte_virtual_tail() {
    let mut base = vec![0; 1024];
    base[512..].fill(0x5a);
    base[72..76].copy_from_slice(&512u32.to_le_bytes());
    let mut image = Image::new(&base);
    let mut output = OutputState {
        name: b".data".to_vec(),
        chars: 0xc0000040,
        rva: 4096,
        file_off: 512,
        size: 0x80000000,
        reserve: (0, 1024),
        cursor: 512,
    };
    let headers = Headers {
        machine: 0x8664,
        pe32: false,
        optional: 64,
        section_alignment: 4096,
        file_alignment: 512,
        dll_characteristics: 0,
        sections: vec![SectionHeader {
            at: 384,
            name: *b".data\0\0\0",
            virtual_size: 0x80000000,
            rva: 4096,
            raw_offset: 512,
            raw_size: 512,
        }],
    };
    assert!(
        ensure(&mut output, &headers, 0, 512, true, &mut image)
            .unwrap()
            .is_none()
    );
    let updated = ensure(&mut output, &headers, 0, 513, true, &mut image)
        .unwrap()
        .unwrap();
    assert_eq!(updated.sections[0].raw_size, 64 << 10);
    assert_eq!(updated.sections[0].virtual_size, 0x80000000);
    assert_eq!(output.rva, 4096);
    assert_eq!(image.len(), 1024 + (64 << 10));
    assert_eq!(image.read_u32(72), Some(64 << 10));
    assert!(image.read(1024, 512).unwrap().iter().all(|&b| b == 0x5a));
    assert!(image.read(1536, 512).unwrap().iter().all(|&b| b == 0));
    assert!(ensure(&mut output, &updated, 0, 0x80000001, true, &mut image).is_err());
}
