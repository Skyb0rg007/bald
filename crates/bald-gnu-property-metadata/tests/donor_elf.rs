use bald_gnu_property_metadata::{
    elf,
    pauth::{self, CoreInfo},
};

fn put(out: &mut [u8], at: usize, width: usize, value: u64, big: bool) {
    let bytes = if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    out[at..at + width].copy_from_slice(if big {
        &bytes[8 - width..]
    } else {
        &bytes[..width]
    });
}
fn donor(core: CoreInfo, big: bool, extended: bool) -> Vec<u8> {
    let mut attributes = vec![b'A'];
    pauth::append_attributes(&mut attributes, core, big);
    let names = b"\0.shstrtab\0.ARM.attributes\0";
    let mut out = vec![0; 256];
    out[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1]);
    put(&mut out, 18, 2, 183, big);
    put(&mut out, 40, 8, 64, big);
    put(&mut out, 58, 2, 64, big);
    put(&mut out, 60, 2, if extended { 0 } else { 3 }, big);
    put(&mut out, 62, 2, if extended { 0xffff } else { 1 }, big);
    if extended {
        put(&mut out, 64 + 32, 8, 3, big);
        put(&mut out, 64 + 40, 4, 1, big);
    }
    for (index, name, offset, size) in [
        (1, 1, 256, names.len()),
        (2, 11, 256 + names.len(), attributes.len()),
    ] {
        let at = 64 + index * 64;
        put(&mut out, at, 4, name, big);
        put(&mut out, at + 24, 8, offset as u64, big);
        put(&mut out, at + 32, 8, size as u64, big);
        put(&mut out, at + 48, 8, 1, big);
    }
    out.extend(names);
    out.extend(attributes);
    out
}
#[test]
fn donor_attributes_preserve_full_width_and_normalize_invalid_with_extended_headers() {
    for big in [false, true] {
        for extended in [false, true] {
            for core in [
                CoreInfo {
                    platform: u64::MAX,
                    version: 1 << 48,
                },
                CoreInfo {
                    platform: 0,
                    version: 0,
                },
            ] {
                let data = donor(core, big, extended);
                assert!(elf::is_aarch64(&data));
                assert_eq!(elf::attributes_core(&data, Some(core)).unwrap(), Some(core));
                let mismatch = CoreInfo {
                    platform: 1,
                    version: 7,
                };
                assert!(elf::attributes_core(&data, Some(mismatch)).is_err());
                let (_, align, actual_big, elf32) =
                    elf::section(&data, b".ARM.attributes").unwrap();
                assert_eq!((align, actual_big, elf32), (1, big, false));
                let mut truncated = data;
                truncated.pop();
                assert!(elf::section(&truncated, b".ARM.attributes").is_none());
            }
        }
    }
}
