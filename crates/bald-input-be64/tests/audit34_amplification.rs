use bald_binary_read::endian::{Be, ByteOrder, Le};
use bald_input_storage::LinkStorage;

const BLOB: usize = 64 << 10;
const ALIASES: usize = 256;

/// A big-endian s390x ET_DYN whose `ALIASES` SHT_NOTE section headers all
/// name the same `BLOB`-byte range, followed by a `.shstrtab`.
fn aliased_be64_library() -> Vec<u8> {
    let shnum = ALIASES + 2;
    let blob_at = 64;
    let names_at = blob_at + BLOB;
    let names = b"\0.n\0.shstrtab\0";
    let shoff = (names_at + names.len()).next_multiple_of(8);
    let mut d = vec![0u8; shoff + shnum * 64];
    d[..7].copy_from_slice(b"\x7fELF\x02\x02\x01");
    Be::put_at(&mut d, 16, 3u16); // ET_DYN
    Be::put_at(&mut d, 18, 22u16); // EM_S390
    Be::put_at(&mut d, 20, 1u32);
    Be::put_at(&mut d, 40, shoff as u64);
    Be::put_at(&mut d, 52, 64u16);
    Be::put_at(&mut d, 58, 64u16);
    Be::put_at(&mut d, 60, shnum as u16);
    Be::put_at(&mut d, 62, (shnum - 1) as u16);
    d[names_at..names_at + names.len()].copy_from_slice(names);
    let header = |d: &mut Vec<u8>, i: usize, name: u32, ty: u32, off: usize, size: usize| {
        let h = shoff + i * 64;
        Be::put_at::<u32>(d, h, name);
        Be::put_at::<u32>(d, h + 4, ty);
        Be::put_at(d, h + 24, off as u64);
        Be::put_at(d, h + 32, size as u64);
        Be::put_at(d, h + 48, 4u64);
    };
    for i in 1..=ALIASES {
        header(&mut d, i, 1, 7, blob_at, BLOB); // SHT_NOTE ".n"
    }
    header(&mut d, shnum - 1, 4, 3, names_at, names.len()); // SHT_STRTAB
    d
}

/// GNU ld and LLD read a big-endian shared library's tables in place:
/// section headers that alias one byte range must not each get a copy of
/// it in the partial image.
#[test]
fn aliased_library_sections_do_not_multiply_the_partial_image() {
    let data = aliased_be64_library();
    let storage = LinkStorage::new();
    let image = bald_input_be64::transcode(&storage, "aliased.so", &data).unwrap();
    assert!(
        image.len() <= 4 * data.len(),
        "a {}-byte big-endian library transcoded to a {}-byte image",
        data.len(),
        image.len()
    );
}

#[test]
fn aliased_dynamic_tables_are_swapped_once() {
    let mut data = aliased_be64_library();
    let shoff = Be::get_at::<u64>(&data, 40) as usize;
    for i in 1..=ALIASES {
        Be::put_at(&mut data, shoff + i * 64 + 4, 6u32);
    }
    Be::put_at(&mut data, 64, 1u64);
    Be::put_at::<u64>(&mut data, 72, 0x12345678u64);
    let storage = LinkStorage::new();
    let image = bald_input_be64::transcode(&storage, "aliased.so", &data).unwrap();
    let shoff = Le::get_at::<u64>(image, 40) as usize;
    let first = Le::get_at::<u64>(image, shoff + 64 + 24);
    for i in 1..=ALIASES {
        let at = shoff + i * 64 + 24;
        assert_eq!(Le::get_at::<u64>(image, at), first);
    }
    let at = first as usize + 8;
    assert_eq!(Le::get_at::<u64>(image, at), 0x12345678);
    assert!(image.len() <= 4 * data.len());
}

#[test]
fn distinct_overlapping_sections_cannot_amplify_storage() {
    let mut data = aliased_be64_library();
    let shoff = Be::get_at::<u64>(&data, 40) as usize;
    for i in 1..=ALIASES {
        let at = shoff + i * 64;
        Be::put_at(&mut data, at + 24, (64 + i) as u64);
        Be::put_at(&mut data, at + 32, (BLOB - ALIASES) as u64);
    }
    let storage = LinkStorage::new();
    let error = bald_input_be64::transcode(&storage, "overlap.so", &data).unwrap_err();
    assert!(error.to_string().contains("overlapping sections"));
}
