use bald_binary_read::endian::{ByteOrder, Le};
mod fixture;

use bald_pe_dll_import::{import_library, is_dll};

#[test]
fn names_are_read_across_lengths_and_alignments() {
    for padding in 0..32 {
        let prefix = "p".repeat(padding);
        for length in [0, 1, 2, 7, 15, 16, 31, 32, 63, 64, 127, 128, 1024] {
            for name in ["n".repeat(length), "λ".repeat(length)] {
                let image = fixture::dll(&[&prefix, &name], &[0x1000, 0x2000]);
                assert!(is_dll(&image));
                let output = import_library(&image).unwrap().unwrap();
                let expected: Vec<_> = [&prefix, &name].into_iter().filter(|n| !n.is_empty()).cloned().collect();
                assert_eq!(output.exports, expected);
            }
        }
    }
}

#[test]
fn unterminated_names_are_errors_and_non_utf8_names_remain_exact() {
    for length in [1, 2, 15, 16, 31, 32, 63, 64, 255, 1024] {
        let mut image = fixture::dll(&[&"n".repeat(length)], &[0x1000]);
        // Keep the DLL name readable while bounding the export name's section.
        image[0x1c0..0x1c6].copy_from_slice(b"t.dll\0");
        Le::put_at::<u32>(&mut image, 0x200 + 12, 0x1c0u32);
        let names = u32::from_le_bytes(image[0x220..0x224].try_into().unwrap()) as usize;
        let name =
            u32::from_le_bytes(image[0x200 + names - 0x3000..0x204 + names - 0x3000].try_into().unwrap()) as usize;
        let start = 0x200 + name - 0x3000;
        let section = 0x58 + 240 + 2 * 40;
        let mut bounded = image.clone();
        let size = (start + length - 0x200) as u32;
        Le::put_at::<u32>(&mut bounded, section + 16, size);
        let error = format!("{:#}", import_library(&bounded).err().unwrap());
        assert!(error.contains("cannot read a PE export name"));
        assert!(error.contains("malformed PE image"));
        image[start] = 0xff;
        let imports = import_library(&image).unwrap().unwrap();
        assert_eq!(imports.exports[0][0], 0xff);
        assert_eq!(imports.exports[0].len(), length);
    }
}

#[test]
fn truncated_images_are_rejected_without_panicking() {
    let long = "long".repeat(256);
    let image = fixture::dll(&["short", &long], &[0x1000, 0x2000]);
    for length in 0..image.len() {
        let truncated = &image[..length];
        if let Ok(Some(imports)) = import_library(truncated) {
            panic!("a {length}-byte prefix read as a DLL exporting {:?}", imports.exports);
        }
    }
    assert_eq!(import_library(&image).unwrap().unwrap().exports, ["short", &long]);
}
