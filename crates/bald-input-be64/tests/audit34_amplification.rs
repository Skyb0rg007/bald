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
    d[16..18].copy_from_slice(&3u16.to_be_bytes()); // ET_DYN
    d[18..20].copy_from_slice(&22u16.to_be_bytes()); // EM_S390
    d[20..24].copy_from_slice(&1u32.to_be_bytes());
    d[40..48].copy_from_slice(&(shoff as u64).to_be_bytes());
    d[52..54].copy_from_slice(&64u16.to_be_bytes());
    d[58..60].copy_from_slice(&64u16.to_be_bytes());
    d[60..62].copy_from_slice(&(shnum as u16).to_be_bytes());
    d[62..64].copy_from_slice(&((shnum - 1) as u16).to_be_bytes());
    d[names_at..names_at + names.len()].copy_from_slice(names);
    let header = |d: &mut Vec<u8>, i: usize, name: u32, ty: u32, off: usize, size: usize| {
        let h = shoff + i * 64;
        d[h..h + 4].copy_from_slice(&name.to_be_bytes());
        d[h + 4..h + 8].copy_from_slice(&ty.to_be_bytes());
        d[h + 24..h + 32].copy_from_slice(&(off as u64).to_be_bytes());
        d[h + 32..h + 40].copy_from_slice(&(size as u64).to_be_bytes());
        d[h + 48..h + 56].copy_from_slice(&4u64.to_be_bytes());
    };
    for i in 1..=ALIASES {
        header(&mut d, i, 1, 7, blob_at, BLOB); // SHT_NOTE ".n"
    }
    header(&mut d, shnum - 1, 4, 3, names_at, names.len()); // SHT_STRTAB
    d
}

/// Severity: unbounded-allocation (hostile input). Same root cause as
/// A34-BINFMT-01, in the big-endian 64-bit transcoder.
///
/// Reference: GNU ld and LLD read a big-endian shared library's tables in
/// place, so section headers that alias one byte range cost nothing beyond
/// the mapped file. `bald_input_be64::partial` (crates/bald-input-be64/src/
/// lib.rs), which builds a shared library's little-endian image, gives every
/// kept section its own copy of its bytes, so `n` headers naming the same
/// `m`-byte range demand an `n * m`-byte arena allocation.
///
/// Repro: 256 SHT_NOTE headers all pointing at one 64 KiB blob.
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
    let shoff = u64::from_be_bytes(data[40..48].try_into().unwrap()) as usize;
    for i in 1..=ALIASES {
        data[shoff + i * 64 + 4..shoff + i * 64 + 8].copy_from_slice(&6u32.to_be_bytes());
    }
    data[64..72].copy_from_slice(&1u64.to_be_bytes());
    data[72..80].copy_from_slice(&0x12345678u64.to_be_bytes());
    let storage = LinkStorage::new();
    let image = bald_input_be64::transcode(&storage, "aliased.so", &data).unwrap();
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
    let mut data = aliased_be64_library();
    let shoff = u64::from_be_bytes(data[40..48].try_into().unwrap()) as usize;
    for i in 1..=ALIASES {
        let at = shoff + i * 64;
        data[at + 24..at + 32].copy_from_slice(&((64 + i) as u64).to_be_bytes());
        data[at + 32..at + 40].copy_from_slice(&((BLOB - ALIASES) as u64).to_be_bytes());
    }
    let storage = LinkStorage::new();
    let error = bald_input_be64::transcode(&storage, "overlap.so", &data).unwrap_err();
    assert!(error.to_string().contains("overlapping sections"));
}
