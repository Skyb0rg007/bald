use bald_input_elf32::{transcode, transcode_summary};
use bald_input_storage::LinkStorage;

fn object(class: u8, be: bool) -> Vec<u8> {
    let size = if class == 1 { 52 } else { 64 };
    let shsize = if class == 1 { 40 } else { 64 };
    let mut data = vec![0; size + shsize];
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, if be { 2 } else { 1 }, 1]);
    let put = |data: &mut [u8], off: usize, width: usize, value: u64| {
        let bytes = if be { value.to_be_bytes() } else { value.to_le_bytes() };
        let range = if be { 8 - width..8 } else { 0..width };
        data[off..off + width].copy_from_slice(&bytes[range]);
    };
    put(&mut data, 16, 2, 1);
    put(&mut data, 20, 4, 1);
    put(&mut data, if class == 1 { 32 } else { 40 }, if class == 1 { 4 } else { 8 }, size as u64);
    put(&mut data, if class == 1 { 40 } else { 52 }, 2, size as u64);
    put(&mut data, if class == 1 { 46 } else { 58 }, 2, shsize as u64);
    put(&mut data, if class == 1 { 48 } else { 60 }, 2, 1);
    data
}

#[test]
fn invalid_headers_are_rejected_for_each_class_and_endianness() {
    for (class, be) in [(1, false), (1, true), (2, true)] {
        let (shoff, ehsize) = if class == 1 { (32..36, 40..42) } else { (40..48, 52..54) };
        let overlapping = if be { shoff.end - 1 } else { shoff.start };
        type Corrupt<'a> = (&'a str, &'a dyn Fn(&mut [u8]));
        let corruptions: [Corrupt; 4] = [
            ("identification version", &|data: &mut [u8]| data[6] = 0),
            ("header version", &|data: &mut [u8]| data[20..24].fill(0)),
            ("header size", &|data: &mut [u8]| data[ehsize.clone()].fill(0)),
            ("overlapping section table", &|data: &mut [u8]| {
                data[shoff.clone()].fill(0);
                data[overlapping] = 8;
            }),
        ];
        for (what, corrupt) in corruptions {
            let mut data = object(class, be);
            corrupt(&mut data[..]);
            let storage = LinkStorage::new();
            assert!(transcode(&storage, "bad.o", &data).is_err(), "{what} class={class} be={be}");
            assert!(transcode_summary(&storage, "bad.o", &data).is_err(), "{what} class={class} be={be}");
        }
    }
}

#[test]
fn valid_endian_headers() {
    for (class, be) in [(1, false), (1, true), (2, true)] {
        let data = object(class, be);
        let storage = LinkStorage::new();
        assert!(transcode(&storage, "valid.o", &data).is_ok());
        assert!(transcode_summary(&storage, "valid.o", &data).is_ok());
    }
}
