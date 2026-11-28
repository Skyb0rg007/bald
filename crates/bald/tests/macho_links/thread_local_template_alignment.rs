use crate::support::{Ld64Pairs, MACOS13, header_section, macho_tools, section_bytes};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::LC_SEGMENT_64;
use bald_test_support_macho::lld_pairs::Image;

#[test]
fn tlv_offsets_follow_the_largest_template_alignment() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    for arch in ["arm64", "x86_64"] {
        let obj = t.c(
            arch,
            "_Thread_local int ti=5; _Thread_local long double tb __attribute__((aligned(32))); \
             void *p(void){return &tb;} int *q(void){return &ti;}",
            &[],
        );
        for reference in [false, true] {
            let image = Image::read(&t.link_as(reference, arch, MACOS13, &[&obj], &["-dylib"], true));
            for command in image.commands(LC_SEGMENT_64) {
                for i in 0..Le::get_at::<u32>(command, 64) as usize {
                    let header = 72 + 80 * i;
                    if [0x11, 0x12].contains(&(Le::get_at::<u32>(command, header + 64) & 0xff)) {
                        assert!(Le::get_at::<u32>(command, header + 52) >= 5, "{arch} reference={reference}");
                    }
                }
            }
            let variables = header_section(&image, "__DATA", "__thread_vars").unwrap();
            let template = header_section(&image, "__DATA", "__thread_data").unwrap().address;
            let zero = header_section(&image, "__DATA", "__thread_bss").unwrap().address;
            assert_eq!((zero - template) % 32, 0, "{arch} reference={reference}");
            let descriptors = section_bytes(&image, "__DATA", "__thread_vars");
            for (name, alignment) in [("_ti", 4), ("_tb", 32)] {
                let start = (image.value(name) - variables.address) as usize;
                assert_eq!(
                    Le::get_at::<u64>(&descriptors, start + 16) % alignment,
                    0,
                    "{arch} {name} reference={reference}"
                );
            }
        }
    }
}
