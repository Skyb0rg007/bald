//! Shared key checksums preserve wire bytes and independent corruption checks.
use bald_input_cache_check::{fields_check, key_check};
use bald_input_cache_format::{CacheEntryRecord, CacheHeader, CacheOutputIdentity, load, seal_notes};
use bald_input_name::NameHashContext;
use bald_input_storage::LinkStorage;
use bald_input_types::GsymMeta;
use std::sync::atomic::{AtomicUsize, Ordering};

fn image() -> (Vec<u8>, usize) {
    let names = NameHashContext::default();
    let base = CacheHeader::data_offset(3).unwrap();
    let mut data = vec![0; base + 3 * 256];
    CacheHeader {
        generation: [19; 16],
        code_root: [0; 16],
        entry_count: 3,
        args_hash: 1,
        rename_args_hash: 2,
        output: CacheOutputIdentity::default(),
        notes_offset: base,
        notes_len: 0,
        build_id_offset: 0,
        build_id_len: 0,
        build_id_kind: 0,
        incremental: false,
        recent_relink: false,
        size_relocations: false,
    }
    .encode_into(names.keys(), &mut data);
    for index in 0..3 {
        let at = base + index * 256;
        data[at..at + 3].copy_from_slice(&[b'a' + index as u8, b'.', b'o']);
        for range in
            [at + 16..at + 16 + size_of::<GsymMeta>(), at + 64..at + 64 + size_of::<GsymMeta>(), at + 96..at + 128]
        {
            data[range].fill(index as u8 + 7);
        }
        CacheEntryRecord {
            path_offset: at,
            path_len: 3,
            size: 1,
            mtime_ns: 2,
            stamp: 3,
            symbol_count: 1,
            first_global: 0,
            string_table_len: 1,
            metadata_offset: at + 16,
            symbol_table_hash: 4,
            metadata_count: 1,
            signature_offset: at + 64,
            signature_count: 1,
            section_lengths_offset: at + 96,
            section_lengths_count: 1,
            gc_precompute_offset: at + 104,
            gc_precompute_len: 8,
            merge_scan_offset: at + 112,
            merge_scan_len: 8,
            patch_offset: at + 120,
            patch_len: 8,
        }
        .encode_at(&mut data, index)
        .unwrap();
    }
    seal_notes(&mut data).unwrap();
    (data, base)
}

fn seal_all(data: &mut [u8], count: usize) {
    let keys = CacheHeader::decode_name_hash_keys(data).unwrap();
    let seed = key_check(&keys);
    for index in 0..count {
        CacheEntryRecord::seal_at(data, index, Some(seed)).unwrap();
    }
}

fn inspect(data: &[u8], check: impl FnOnce(&bald_input_cache_format::Loaded<'_>)) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "bald-table-keys-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, data).unwrap();
    {
        let storage = LinkStorage::new();
        let loaded = load(&storage, &path).unwrap();
        assert_eq!(loaded.index.len(), 3);
        check(&loaded);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn batched_sealing_is_byte_identical_and_keys_remain_per_image() {
    for _ in 0..2 {
        let (mut data, _) = image();
        let mut individual = data.clone();
        seal_all(&mut data, 3);
        for index in 0..3 {
            CacheEntryRecord::seal_at(&mut individual, index, None).unwrap();
        }
        assert_eq!(data, individual);
        inspect(&data, |loaded| {
            for _ in 0..2 {
                for entry in loaded.index.values() {
                    assert!(entry.tables_intact(loaded.key_check));
                    assert!(entry.patch_intact());
                }
            }
        });
    }
}

#[test]
fn sharing_the_key_checksum_still_rejects_each_damaged_table_and_key_block() {
    let (mut data, base) = image();
    seal_all(&mut data, 3);
    for offset in [base + 16, base + 64, base + 96, base + 104, base + 112] {
        let mut damaged = data.clone();
        damaged[offset] ^= 1;
        inspect(&damaged, |loaded| {
            assert!(loaded.index[b"b.o".as_slice()].tables_intact(loaded.key_check));
            assert!(!loaded.index[b"a.o".as_slice()].tables_intact(loaded.key_check));
        });
    }
    // The installed keys still have to match the seal of every derived table.
    let mut damaged = data.clone();
    damaged[CacheHeader::PREFIX_LEN + 4097] ^= 1;
    inspect(&damaged, |loaded| {
        assert!(loaded.index.values().all(|entry| !entry.tables_intact(loaded.key_check)));
    });
    let mut damaged = data;
    damaged[base + 120] ^= 1;
    inspect(&damaged, |loaded| {
        let entry = &loaded.index[b"a.o".as_slice()];
        assert!(entry.tables_intact(loaded.key_check));
        assert!(!entry.patch_intact());
    });
}

#[test]
fn old_writer_tables_are_rejected_even_with_valid_checksums_and_old_ir_flags() {
    for old_flags in [0, 64] {
        // Former LLVM and GCC summary flags.
        let (mut data, base) = image();
        let old_row = GsymMeta { len: 1, flags: old_flags, h: 9, c: 11 };
        let at = base + 16;
        data[at..at + size_of::<GsymMeta>()].copy_from_slice(bytemuck::bytes_of(&old_row));
        seal_all(&mut data, 3);
        assert!(CacheHeader::decode(&data).is_some());
        inspect(&data, |loaded| {
            let entry = &loaded.index[b"a.o".as_slice()];
            assert!(entry.tables_intact(loaded.key_check));
            assert_eq!(entry.meta[0].flags, old_flags);
        });
        let current = data.clone();
        // Change only writer identity, then independently reseal the static
        // header so rejection cannot be attributed to a checksum mismatch.
        let writer = u64::from_le_bytes(data[104..112].try_into().unwrap());
        data[104..112].copy_from_slice(&(writer ^ 2).to_le_bytes());
        let check = fields_check([&data[..32], &data[64..102], &data[103..112]]);
        data[60..64].copy_from_slice(&check.to_le_bytes());
        assert_eq!(u32::from_le_bytes(data[60..64].try_into().unwrap()), check);
        assert!(CacheHeader::decode(&data).is_none(), "another writer cannot serve stale derived flags");
        // Same-writer native records keep their existing admission path.
        assert!(CacheHeader::decode(&current).is_some());
    }
}
