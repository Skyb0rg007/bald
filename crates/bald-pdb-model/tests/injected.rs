use bald_binary_read::endian::{ByteOrder, Le};
use bald_pdb_model::hash_string_v1;
use bald_pdb_model::injected::{add, virtual_name};
use rustc_hash::FxHashMap;

fn word(bytes: &[u8], at: usize) -> u32 {
    Le::get_at::<u32>(bytes, at)
}

/// The bitwise definition of PDB's reflected CRC-32 with zero initial and
/// final values, as a naive model of the accelerated one.
fn crc(bytes: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
        }
    }
    crc
}

type Rows<'a> = Vec<Option<(u32, &'a [u8])>>;

/// Where linear probing from `hash % capacity` puts each entry, added in
/// order: the first free bucket at or after its home, wrapping around. Free
/// buckets are found through a path-compressed "next free" forest.
fn probed(capacity: usize, hashes: impl Iterator<Item = u32>) -> Vec<usize> {
    fn free(next: &mut [usize], bucket: usize) -> usize {
        let mut root = bucket;
        while next[root] != root {
            root = next[root];
        }
        let mut at = bucket;
        while next[at] != root {
            (at, next[at]) = (next[at], root);
        }
        root
    }
    let mut next: Vec<usize> = (0..capacity).collect();
    hashes
        .map(|hash| {
            let slot = free(&mut next, hash as usize % capacity);
            next[slot] = (slot + 1) % capacity;
            slot
        })
        .collect()
}

/// A serialized PDB hash table of `(hash, key)` entries, in insertion order,
/// with `value`-byte values: its rows by bucket and its end. The capacity is
/// a power of two at least twice the count.
fn table<'a>(bytes: &'a [u8], entries: &[(u32, u32)], value: usize) -> (Rows<'a>, usize) {
    let count = entries.len();
    assert_eq!(word(bytes, 0) as usize, count);
    let capacity = word(bytes, 4) as usize;
    assert_eq!(capacity, (count * 2).max(2).next_power_of_two());
    let words = word(bytes, 8) as usize;
    assert_eq!(words, capacity.div_ceil(32));
    let mut at = 12 + 4 * words;
    assert_eq!(word(bytes, at), 0, "no deleted buckets");
    at += 4;
    let mut rows = vec![None; capacity];
    for (bucket, row) in rows.iter_mut().enumerate() {
        if word(bytes, 12 + 4 * (bucket / 32)) >> (bucket % 32) & 1 == 1 {
            *row = Some((word(bytes, at), &bytes[at + 4..at + 4 + value]));
            at += 4 + value;
        }
    }
    assert_eq!(rows.iter().flatten().count(), count);
    for (&slot, &(_, key)) in probed(capacity, entries.iter().map(|&(hash, _)| hash)).iter().zip(entries) {
        assert_eq!(rows[slot].map(|(key, _)| key), Some(key), "bucket {slot}");
    }
    (rows, at)
}

fn check(sources: &[(String, Vec<u8>)]) {
    let keys: Vec<_> = sources.iter().flat_map(|(name, _)| [name.clone(), virtual_name(name)]).collect();
    let names: FxHashMap<_, _> = keys.iter().enumerate().map(|(i, key)| (key.as_str(), i as u32)).collect();
    let mut streams = vec![vec![0x5a]; 7];
    let named = add(sources, &names, &mut streams).unwrap();
    assert_eq!(named[..2], [("/LinkInfo".to_owned(), 5), ("/names".to_owned(), 6)]);
    if sources.is_empty() {
        assert_eq!((named.len(), streams.len()), (2, 7));
        return;
    }
    assert_eq!(named[2], ("/src/headerblock".to_owned(), 7));
    assert_eq!(streams.len(), 8 + sources.len());
    let header = &streams[7];
    assert_eq!([word(header, 0), word(header, 4)], [19980827, header.len() as u32]);
    let order: FxHashMap<_, _> =
        sources.iter().enumerate().map(|(i, (name, _))| (names[virtual_name(name).as_str()], i)).collect();
    let entries: Vec<_> =
        sources.iter().map(|(name, _)| names[virtual_name(name).as_str()]).map(|key| (key & 0xffff, key)).collect();
    let (rows, end) = table(&header[64..], &entries, 40);
    assert_eq!(64 + end, header.len());
    for (key, descriptor) in rows.into_iter().flatten() {
        let (name, content) = &sources[order[&key]];
        let fields: Vec<_> = (0..10).map(|i| word(descriptor, 4 * i)).collect();
        let expected = [40, 19980827, crc(content), content.len() as u32, names[name.as_str()], 1, key, 0, 0, 0];
        assert_eq!(fields, expected, "{name}");
    }
    for (i, (name, content)) in sources.iter().enumerate() {
        assert_eq!(named[3 + i], (format!("/src/files/{}", virtual_name(name)), 8 + i as u32));
        assert_eq!(&streams[8 + i], content);
    }
}

/// An info stream: header, GUID, the names' bytes, the named-stream table
/// (keyed by each name's offset, hashed by its 16-bit truncated v1 hash) and
/// the IPI feature word.
fn check_info(guid: [u8; 16], named: &[(String, u32)]) {
    let info = bald_pdb_model::info_stream(guid, named).unwrap();
    assert_eq!([word(&info, 0), word(&info, 4), word(&info, 8)], [20_000_404, 0, 1]);
    assert_eq!(info[12..28], guid);
    let strings: Vec<u8> = named.iter().flat_map(|(name, _)| name.bytes().chain([0])).collect();
    assert_eq!(word(&info, 28) as usize, strings.len());
    assert_eq!(&info[32..32 + strings.len()], strings);
    let mut offsets = FxHashMap::default();
    let mut entries = Vec::new();
    let mut offset = 0;
    for (i, (name, _)) in named.iter().enumerate() {
        offsets.insert(offset, i);
        entries.push((u32::from(hash_string_v1(name.as_bytes()) as u16), offset));
        offset += name.len() as u32 + 1;
    }
    let start = 32 + strings.len();
    let (rows, end) = table(&info[start..], &entries, 4);
    for (key, value) in rows.into_iter().flatten() {
        assert_eq!(value, named[offsets[&key]].1.to_le_bytes());
    }
    assert_eq!(info[start + end..], 20140508u32.to_le_bytes());
}

#[test]
fn source_descriptors_tables_and_streams_follow_the_format() {
    check(&[]);
    for len in [
        0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 4095, 4096, 4097,
        16384,
    ] {
        let bytes = (0..len).map(|i| ((i * 73 + i / 256) % 256) as u8).collect();
        check(&[("Folder/VIEW.Natvis".into(), bytes)]);
    }
    for value in 0..=255u8 {
        check(&[("constant.natvis".into(), vec![value; 257])]);
    }
    check(&[("known.natvis".into(), b"123456789".to_vec())]);
    check(&(0..64).map(|i| (format!("Directory/VIEW_{i}.Natvis"), vec![i as u8; i * 127])).collect::<Vec<_>>());
}

#[test]
fn sources_differing_only_in_case_or_slashes_are_duplicates() {
    let sources = [("dir/same.natvis".to_owned(), vec![1]), ("DIR\\SAME.NATVIS".to_owned(), vec![2])];
    let names = FxHashMap::from_iter([("dir/same.natvis", 0), ("dir\\same.natvis", 1), ("DIR\\SAME.NATVIS", 2)]);
    let error = add(&sources, &names, &mut vec![Vec::new(); 7]).unwrap_err();
    assert_eq!(error.to_string(), "duplicate injected source: DIR\\SAME.NATVIS");
}

#[test]
fn descriptor_uses_the_zero_initial_zero_xor_crc_check_value() {
    let sources = vec![("known.natvis".to_owned(), b"123456789".to_vec())];
    let names = FxHashMap::from_iter([("known.natvis", 0)]);
    let mut streams = vec![Vec::new(); 7];
    add(&sources, &names, &mut streams).unwrap();
    // One source: 64-byte descriptor header, 20-byte hash header, 4-byte key,
    // then the descriptor's CRC at byte 8. PDB's zero-initial/zero-xor-out
    // check value is 0x2dfd2d88.
    assert_eq!(&streams[7][96..100], &0x2dfd2d88u32.to_le_bytes());
}

#[test]
fn info_streams_keep_names_and_collision_order() {
    for count in [0usize, 1, 2, 3, 7, 8, 9, 16, 31, 32, 33, 64, 1024, 4096, 16384, 32768, 65536] {
        let named: Vec<_> = (0..count)
            .map(|i| {
                let name = match i % 5 {
                    0 if count <= 1024 => String::new(),
                    1 if count <= 1024 => "/names".to_owned(),
                    2 => format!("/src/files/Directory/VIEW_{i:08x}.Natvis"),
                    3 => format!("/多字节/{i}"),
                    _ => format!("/src/files/scope_{i}/types"),
                };
                (name, if i % 2 == 0 { u32::MAX } else { i as u32 })
            })
            .collect();
        check_info([0xff; 16], &named);
    }
}

#[test]
fn large_named_tables_probe_across_word_boundaries_and_wraparound() {
    let keys = [
        ("}$wHVE=$", 0usize),
        ("||!)V5kM", 1),
        (":gc~D%#0", 31),
        ("_H8eMTKw", 32),
        ("7E@r@+!p", 63),
        ("}#}>6S?\"", 64),
        ("uDv+}qA?", 2047),
        ("F9_3>E8l", 4095),
        (r"=|SN\8Fs", 8191),
    ];
    for (name, bucket) in keys {
        assert_eq!(bald_pdb_model::hash_string_v1(name.as_bytes()) as usize & 8191, bucket);
    }
    assert_eq!(bald_pdb_model::hash_string_v1(keys[8].0.as_bytes()) as u16, u16::MAX);
    for count in [1023usize, 1024, 1025, 2048, 4096, 16383, 16384, 16385] {
        for key in 0..=keys.len() {
            let named: Vec<_> = (0..count)
                .map(|i| {
                    let at = if key == keys.len() { (i * 7 + i / 33) % keys.len() } else { key };
                    (keys[at].0.to_owned(), u32::MAX - i as u32 * 65537)
                })
                .collect();
            check_info([0x42; 16], &named);
        }
    }
}
