use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_storage::LinkStorage;

const BLOB: usize = 64 << 10;
const ALIASES: usize = 256;

/// An i386 ET_REL object whose `ALIASES` PROGBITS section headers all name
/// the same `BLOB`-byte range, followed by a `.shstrtab`.
fn aliased_elf32() -> Vec<u8> {
    let shnum = ALIASES + 2;
    let blob_at = 52;
    let names_at = blob_at + BLOB;
    let names = b"\0.a\0.shstrtab\0";
    let shoff = (names_at + names.len()).next_multiple_of(4);
    let mut d = vec![0u8; shoff + shnum * 40];
    d[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    Le::put_at(&mut d, 16, 1u16); // ET_REL
    Le::put_at(&mut d, 18, 3u16); // EM_386
    Le::put_at(&mut d, 20, 1u32);
    Le::put_at(&mut d, 32, shoff as u32);
    Le::put_at(&mut d, 40, 52u16);
    Le::put_at(&mut d, 46, 40u16);
    Le::put_at(&mut d, 48, shnum as u16);
    Le::put_at(&mut d, 50, (shnum - 1) as u16);
    d[names_at..names_at + names.len()].copy_from_slice(names);
    let header = |d: &mut Vec<u8>, i: usize, name: u32, ty: u32, off: usize, size: usize| {
        let h = shoff + i * 40;
        Le::put_at::<u32>(d, h, name);
        Le::put_at::<u32>(d, h + 4, ty);
        Le::put_at(d, h + 16, off as u32);
        Le::put_at(d, h + 20, size as u32);
        Le::put_at(d, h + 32, 1u32);
    };
    for i in 1..=ALIASES {
        header(&mut d, i, 1, 1, blob_at, BLOB); // SHT_PROGBITS ".a"
    }
    header(&mut d, shnum - 1, 4, 3, names_at, names.len()); // SHT_STRTAB
    d
}

/// GNU ld and LLD read ELFCLASS32 tables in place: section headers that
/// alias one byte range must not each get a copy of it when widened.
#[test]
fn aliased_sections_do_not_multiply_the_widened_image() {
    let data = aliased_elf32();
    let storage = LinkStorage::new();
    let image = bald_input_elf32::transcode(&storage, "aliased.o", &data).unwrap();
    assert!(
        image.len() <= 4 * data.len(),
        "a {}-byte ELF32 object widened to a {}-byte image",
        data.len(),
        image.len()
    );
}

#[test]
fn aliased_symbol_tables_are_widened_once() {
    let mut data = aliased_elf32();
    let shoff = Le::get_at::<u32>(&data, 32) as usize;
    for i in 1..=ALIASES {
        Le::put_at(&mut data, shoff + i * 40 + 4, 2u32);
    }
    Le::put_at::<u32>(&mut data, 56, 0x12345678u32); // first st_value
    let storage = LinkStorage::new();
    let image = bald_input_elf32::transcode(&storage, "aliased.o", &data).unwrap();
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
    let mut data = aliased_elf32();
    let shoff = Le::get_at::<u32>(&data, 32) as usize;
    for i in 1..=ALIASES {
        let at = shoff + i * 40;
        Le::put_at(&mut data, at + 16, (52 + i) as u32);
        Le::put_at(&mut data, at + 20, (BLOB - ALIASES) as u32);
    }
    let storage = LinkStorage::new();
    let error = bald_input_elf32::transcode(&storage, "overlap.o", &data).unwrap_err();
    assert!(error.to_string().contains("overlapping sections"));
}
