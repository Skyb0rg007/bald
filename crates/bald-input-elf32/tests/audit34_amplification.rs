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
    d[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    d[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
    d[40..42].copy_from_slice(&52u16.to_le_bytes());
    d[46..48].copy_from_slice(&40u16.to_le_bytes());
    d[48..50].copy_from_slice(&(shnum as u16).to_le_bytes());
    d[50..52].copy_from_slice(&((shnum - 1) as u16).to_le_bytes());
    d[names_at..names_at + names.len()].copy_from_slice(names);
    let header = |d: &mut Vec<u8>, i: usize, name: u32, ty: u32, off: usize, size: usize| {
        let h = shoff + i * 40;
        d[h..h + 4].copy_from_slice(&name.to_le_bytes());
        d[h + 4..h + 8].copy_from_slice(&ty.to_le_bytes());
        d[h + 16..h + 20].copy_from_slice(&(off as u32).to_le_bytes());
        d[h + 20..h + 24].copy_from_slice(&(size as u32).to_le_bytes());
        d[h + 32..h + 36].copy_from_slice(&1u32.to_le_bytes());
    };
    for i in 1..=ALIASES {
        header(&mut d, i, 1, 1, blob_at, BLOB); // SHT_PROGBITS ".a"
    }
    header(&mut d, shnum - 1, 4, 3, names_at, names.len()); // SHT_STRTAB
    d
}

/// Severity: unbounded-allocation (hostile input).
///
/// Reference: GNU ld and LLD read ELFCLASS32 tables in place, so section
/// headers that alias one byte range cost nothing beyond the mapped file.
/// bald's widening (`bald_input_elf32::widen_in`, crates/bald-input-elf32/
/// src/lib.rs) lays the 64-bit image out with a fresh copy of every
/// section's bytes, so `n` headers naming the same `m`-byte range demand an
/// `n * m`-byte arena allocation: a 1 MiB object with 25,000 such headers
/// asks for ~25 GiB. Here a 66 KiB object widens to a 16 MiB image.
///
/// Repro: 256 SHT_PROGBITS headers all pointing at one 64 KiB blob.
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
    let shoff = u32::from_le_bytes(data[32..36].try_into().unwrap()) as usize;
    for i in 1..=ALIASES {
        data[shoff + i * 40 + 4..shoff + i * 40 + 8].copy_from_slice(&2u32.to_le_bytes());
    }
    data[56..60].copy_from_slice(&0x12345678u32.to_le_bytes()); // first st_value
    let storage = LinkStorage::new();
    let image = bald_input_elf32::transcode(&storage, "aliased.o", &data).unwrap();
    let shoff = u64::from_le_bytes(image[40..48].try_into().unwrap()) as usize;
    let first = u64::from_le_bytes(image[shoff + 64 + 24..shoff + 64 + 32].try_into().unwrap());
    for i in 1..=ALIASES {
        let at = shoff + i * 64 + 24;
        assert_eq!(u64::from_le_bytes(image[at..at + 8].try_into().unwrap()), first);
    }
    let at = first as usize + 8;
    assert_eq!(u64::from_le_bytes(image[at..at + 8].try_into().unwrap()), 0x12345678);
    assert!(image.len() <= 4 * data.len());
}

#[test]
fn distinct_overlapping_sections_cannot_amplify_storage() {
    let mut data = aliased_elf32();
    let shoff = u32::from_le_bytes(data[32..36].try_into().unwrap()) as usize;
    for i in 1..=ALIASES {
        let at = shoff + i * 40;
        data[at + 16..at + 20].copy_from_slice(&((52 + i) as u32).to_le_bytes());
        data[at + 20..at + 24].copy_from_slice(&((BLOB - ALIASES) as u32).to_le_bytes());
    }
    let storage = LinkStorage::new();
    let error = bald_input_elf32::transcode(&storage, "overlap.o", &data).unwrap_err();
    assert!(error.to_string().contains("overlapping sections"));
}
