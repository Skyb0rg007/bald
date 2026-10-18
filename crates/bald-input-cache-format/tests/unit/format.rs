use super::*;
use bald_cache_gc_codec::GcPreParts;
use bald_input_name::NameHashContext;

#[test]
fn gc_precompute_layout_requires_representable_structure() {
    let empty_offsets = GcPreParts {
        edges: &[],
        offsets: &[],
        referenced: &[],
        rank: &[0],
        pinned: &[],
        fdes: &[],
    };
    assert!(empty_offsets.encode_plan().is_none());

    let mismatched_rank = GcPreParts {
        offsets: &[0],
        rank: &[],
        ..empty_offsets
    };
    assert!(mismatched_rank.encode_plan().is_none());

    let valid = GcPreParts {
        offsets: &[0],
        rank: &[0],
        ..empty_offsets
    }
    .encode_plan()
    .unwrap();
    let mut short = vec![0; valid.encoded_len() - 1];
    assert!(valid.encode_into(&mut short).is_none());
    let mut exact = vec![0; valid.encoded_len()];
    valid.encode_into(&mut exact).unwrap();
    assert!(GcPreParts::decode(&exact, 0, 0).is_some());
}

#[test]
fn header_and_entry_codec_preserve_the_existing_wire_layout() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let data_offset = CacheHeader::data_offset(1).unwrap();
    let mut data = vec![0u8; data_offset + 64];
    let header = CacheHeader {
        generation: [0x19; 16],
        code_root: [0x39; 16],
        entry_count: 1,
        args_hash: 0x11,
        rename_args_hash: 0x22,
        output: CacheOutputIdentity {
            size: 0x33,
            mtime_ns: 0x44,
            inode: 0x55,
            device: 0x66,
            ctime_ns: 0x77,
            digest: Some(OutputDigest::new(Some(0x88), [0x99; OUTPUT_DIGEST_LEN])),
        },
        notes_offset: data_offset,
        notes_len: 64,
        build_id_offset: 0x77,
        build_id_len: 20,
        build_id_kind: 1,
        incremental: true,
        recent_relink: false,
        size_relocations: true,
    };
    header.encode_into(keys, &mut data);
    let entry = CacheEntryRecord {
        path_offset: data_offset,
        path_len: 9,
        size: 101,
        mtime_ns: 202,
        stamp: 212,
        symbol_count: 303,
        first_global: 4,
        string_table_len: 505,
        metadata_offset: data_offset + 8,
        symbol_table_hash: 606,
        metadata_count: 7,
        signature_offset: data_offset + 16,
        signature_count: 8,
        section_lengths_offset: data_offset + 24,
        section_lengths_count: 9,
        gc_precompute_offset: data_offset + 32,
        gc_precompute_len: 10,
        merge_scan_offset: data_offset + 40,
        merge_scan_len: 11,
        patch_offset: data_offset + 48,
        patch_len: 12,
    };
    let entry_offset = entry.encode_at(&mut data, 0).unwrap();

    assert_eq!(CacheHeader::decode(&data), Some(header));
    assert_eq!(
        CacheHeader::decode_name_hash_keys(&data).unwrap(),
        *keys.words()
    );
    assert_eq!(
        CacheEntryRecord::decode_at(&data, 0),
        Some(DecodedCacheEntry {
            wire_offset: entry_offset,
            record: entry,
        })
    );
    assert_eq!(rd_u64(&data, 32), Some(header.args_hash));
    assert_eq!(rd_u64(&data, HEADER_OUT_SIZE), Some(header.output.size));
    assert_eq!(
        rd_u64(&data, HEADER_OUT_CTIME),
        Some(header.output.ctime_ns)
    );
    assert_eq!(rd_u64(&data, entry_offset + 24), Some(entry.mtime_ns));

    let patch = CacheHeader::output_times_patch(909, 919);
    data[patch.offset()..patch.offset() + patch.bytes().len()].copy_from_slice(patch.bytes());
    let output = CacheHeader::decode(&data).unwrap().output;
    assert_eq!((output.mtime_ns, output.ctime_ns), (909, 919));
}

#[test]
fn root_and_output_commit_marker_have_disjoint_wire_fields() {
    let root = CacheHeader::code_root_patch([0xa9; 16]);
    let identity = CacheHeader::output_identity_patch(CacheOutputIdentity::default());
    assert_eq!(identity.bytes().len(), 80);
    assert_eq!(identity.offset() + identity.bytes().len(), root.offset());
    assert_eq!(root.offset() + root.bytes().len(), CacheHeader::PREFIX_LEN);
}
