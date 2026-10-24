mod fixture;
mod reference;

use bald_pe_dll_import::{import_library, is_dll};

fn compare(image: &[u8]) {
    assert_eq!(is_dll(image), reference::is_dll(image));
    match (import_library(image), reference::import_library(image)) {
        (Ok(Some(actual)), Ok(Some(expected))) => {
            assert_eq!(actual.name, expected.name);
            assert_eq!(actual.exports, expected.exports);
            assert_eq!(actual.archive, expected.archive);
        }
        (Ok(None), Ok(None)) => {}
        (Err(actual), Err(expected)) => assert_eq!(format!("{actual:#}"), format!("{expected:#}")),
        _ => panic!("DLL reader result changed"),
    }
}

#[test]
fn names_match_scalar_reader_across_lengths_and_alignments() {
    for padding in 0..32 {
        let prefix = "p".repeat(padding);
        for length in [0, 1, 2, 7, 15, 16, 31, 32, 63, 64, 127, 128, 1024] {
            for name in ["n".repeat(length), "λ".repeat(length)] {
                let image = fixture::dll(&[&prefix, &name], &[0x1000, 0x2000]);
                compare(&image);
                let output = import_library(&image).unwrap().unwrap();
                let expected: Vec<_> = [&prefix, &name]
                    .into_iter()
                    .filter(|n| !n.is_empty())
                    .cloned()
                    .collect();
                assert_eq!(output.exports, expected);
            }
        }
    }
}

#[test]
fn unterminated_and_invalid_utf8_names_preserve_errors() {
    for length in [1, 2, 15, 16, 31, 32, 63, 64, 255, 1024] {
        let mut image = fixture::dll(&[&"n".repeat(length)], &[0x1000]);
        // Keep the DLL name readable while bounding the export name's section.
        image[0x1c0..0x1c6].copy_from_slice(b"t.dll\0");
        image[0x200 + 12..0x200 + 16].copy_from_slice(&0x1c0u32.to_le_bytes());
        let names = u32::from_le_bytes(image[0x220..0x224].try_into().unwrap()) as usize;
        let name = u32::from_le_bytes(
            image[0x200 + names - 0x3000..0x204 + names - 0x3000]
                .try_into()
                .unwrap(),
        ) as usize;
        let start = 0x200 + name - 0x3000;
        let section = 0x58 + 240 + 2 * 40;
        let mut bounded = image.clone();
        let size = (start + length - 0x200) as u32;
        bounded[section + 16..section + 20].copy_from_slice(&size.to_le_bytes());
        compare(&bounded);
        let error = format!("{:#}", import_library(&bounded).err().unwrap());
        assert!(error.contains("cannot read a PE export name"));
        assert!(error.contains("malformed PE image"));
        image[start] = 0xff;
        compare(&image);
        assert!(format!("{:#}", import_library(&image).err().unwrap()).contains("not UTF-8"));
    }
}

#[test]
fn truncated_images_match_scalar_reader() {
    let image = fixture::dll(&["short", &"long".repeat(256)], &[0x1000, 0x2000]);
    for length in 0..=image.len() {
        compare(&image[..length]);
    }
}
