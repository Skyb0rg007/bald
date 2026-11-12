//! Native-summary certificate bits remain independent of symbol semantics/cache wire bytes.
use bald_input_cache_format::{CacheEntryRecord, CacheHeader, CacheOutputIdentity, load, seal_notes};
use bald_input_name::NameHashContext;
use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use std::sync::atomic::{AtomicUsize, Ordering};

const NATIVE_SECTION_DEFINITION: u32 = 1 << 20;

fn object(name: &[u8], info: u8, shndx: u16, section: &[u8], kind: u32, flags: u64) -> Vec<u8> {
    let mut names = vec![0];
    let offsets: Vec<_> = [section, b".strtab", b".symtab", b".shstrtab"]
        .into_iter()
        .map(|name| {
            let at = names.len() as u32;
            names.extend_from_slice(name);
            names.push(0);
            at
        })
        .collect();
    let text = 64 + 5 * 64;
    let strings = text + 1;
    let symtab = (strings + name.len() + 2 + 7) & !7;
    let shstr = symtab + 48;
    let mut data = vec![0; shstr + names.len()];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&1u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&5u16.to_le_bytes());
    data[62..64].copy_from_slice(&4u16.to_le_bytes());
    data[text] = 0xc3;
    data[strings + 1..strings + 1 + name.len()].copy_from_slice(name);
    data[symtab + 24..symtab + 28].copy_from_slice(&1u32.to_le_bytes());
    data[symtab + 28] = info;
    data[symtab + 30..symtab + 32].copy_from_slice(&shndx.to_le_bytes());
    data[shstr..].copy_from_slice(&names);
    for (index, section_kind, section_flags, at, size, link, first, entry) in [
        (1, kind, flags, text, 1, 0u32, 0u32, 0u64),
        (2, 3, 0, strings, name.len() + 2, 0, 0, 0),
        (3, 2, 0, symtab, 48, 2, 1, 24),
        (4, 3, 0, shstr, names.len(), 0, 0, 0),
    ] {
        let header = 64 + index * 64;
        data[header..header + 4].copy_from_slice(&offsets[index - 1].to_le_bytes());
        data[header + 4..header + 8].copy_from_slice(&section_kind.to_le_bytes());
        data[header + 8..header + 16].copy_from_slice(&section_flags.to_le_bytes());
        data[header + 24..header + 32].copy_from_slice(&(at as u64).to_le_bytes());
        data[header + 32..header + 40].copy_from_slice(&(size as u64).to_le_bytes());
        data[header + 40..header + 44].copy_from_slice(&link.to_le_bytes());
        data[header + 44..header + 48].copy_from_slice(&first.to_le_bytes());
        data[header + 56..header + 64].copy_from_slice(&entry.to_le_bytes());
    }
    data
}

#[test]
fn plain_certificate_is_an_independent_first_row_bit() {
    let bytes = object(b"f", 0x12, 1, b".text", 1, 6);
    let storage = LinkStorage::new();
    let scan = scan_member_retained(&storage, "plain.o", &bytes).unwrap();
    assert!(matches!(scan.symbols, [LazySym::StrongDef(b"f")]));
    assert_eq!(
        scan.metadata[0].flags,
        GsymMeta::NON_DATA_DEFINITION | GsymMeta::PLAIN_NATIVE_MEMBER | NATIVE_SECTION_DEFINITION
    );
    assert_eq!(size_of::<GsymMeta>(), 24);
    let semantic = GsymMeta::DEFAULT_VERSION
        | GsymMeta::LOCAL_REFERENCE
        | GsymMeta::GROUPED_DEFINITION
        | GsymMeta::NON_DATA_DEFINITION
        | GsymMeta::REGISTER_REFERENCE
        | GsymMeta::JUST_SYMBOLS_SECTION
        | NATIVE_SECTION_DEFINITION;
    assert_eq!(GsymMeta::PLAIN_NATIVE_MEMBER & semantic, 0);
}

#[test]
fn only_the_first_of_multiple_global_rows_carries_the_certificate() {
    let mut bytes = object(b"f", 0x12, 1, b".text", 1, 6);
    let symtab_header = 64 + 3 * 64;
    let names_header = 64 + 4 * 64;
    let table = u64::from_le_bytes(bytes[symtab_header + 24..symtab_header + 32].try_into().unwrap()) as usize;
    let names = u64::from_le_bytes(bytes[names_header + 24..names_header + 32].try_into().unwrap()) as usize;
    let second = bytes[table + 24..table + 48].to_vec();
    bytes.splice(names..names, second);
    bytes[symtab_header + 32..symtab_header + 40].copy_from_slice(&72u64.to_le_bytes());
    bytes[names_header + 24..names_header + 32].copy_from_slice(&((names + 24) as u64).to_le_bytes());
    let storage = LinkStorage::new();
    let scan = scan_member_retained(&storage, "two.o", &bytes).unwrap();
    assert_eq!(scan.metadata.len(), 2);
    assert_ne!(scan.metadata[0].flags & GsymMeta::PLAIN_NATIVE_MEMBER, 0);
    assert_eq!(scan.metadata[1].flags, GsymMeta::NON_DATA_DEFINITION | NATIVE_SECTION_DEFINITION);
}

#[test]
fn llvm_fat_exclusion_uses_exact_section_names() {
    for section in [b".llvm.lto.extra".as_slice(), b".llvmbc.extra"] {
        let bytes = object(b"f", 0x12, 1, section, 1, 6);
        let storage = LinkStorage::new();
        let scan = scan_member_retained(&storage, "ordinary.o", &bytes).unwrap();
        assert_ne!(scan.metadata[0].flags & GsymMeta::PLAIN_NATIVE_MEMBER, 0);
    }
}

#[test]
fn uncertain_symbol_and_container_facts_never_set_the_marker() {
    for (name, info, shndx, section, kind, flags) in [
        (b"f".as_slice(), 0x22, 1, b".text".as_slice(), 1, 6),
        (b"f", 0x11, 0xfff2, b".data", 1, 3),
        (b"f", 0xa2, 1, b".text", 1, 6),
        (b"f", 0x1a, 1, b".text", 1, 6),
        (b"f", 0x16, 1, b".tdata", 1, 0x403),
        (b"f@V", 0x12, 1, b".text", 1, 6),
        (b"f@@V", 0x12, 1, b".text", 1, 6),
        (b"f", 0x12, 1, b".text", 1, 0x206),
        (b"f", 0x12, 1, b".group", 17, 0),
        (b"f", 0x12, 1, b".gnu.linkonce.t.f", 1, 6),
        (b"f", 0x12, 1, b".gnu.lto_.opts", 1, 0),
        (b"f", 0x12, 1, b".llvm.lto", 1, 0),
        (b"f", 0x12, 1, b".llvmbc", 1, 0),
        (b"f", 0x12, 1, b".deplibs", 0x6fff_4c04, 0),
    ] {
        let bytes = object(name, info, shndx, section, kind, flags);
        let storage = LinkStorage::new();
        let scan = scan_member_retained(&storage, "uncertain.o", &bytes).unwrap();
        assert_eq!(scan.metadata[0].flags & GsymMeta::PLAIN_NATIVE_MEMBER, 0, "{name:?} {info:x} {section:?}");
        if name == b"f@@V" {
            assert_ne!(scan.metadata[0].flags & GsymMeta::DEFAULT_VERSION, 0);
        }
    }
}

fn cache_image(meta: GsymMeta) -> (Vec<u8>, usize) {
    let names = NameHashContext::default();
    let base = CacheHeader::data_offset(1).unwrap();
    let mut data = vec![0; base + 64];
    CacheHeader {
        generation: [19; 16],
        code_root: [0; 16],
        entry_count: 1,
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
    data[base..base + 3].copy_from_slice(b"x.o");
    let at = base + 16;
    data[at..at + size_of::<GsymMeta>()].copy_from_slice(bytemuck::bytes_of(&meta));
    CacheEntryRecord {
        path_offset: base,
        path_len: 3,
        size: 1,
        mtime_ns: 2,
        stamp: 3,
        symbol_count: 2,
        first_global: 1,
        string_table_len: 3,
        metadata_offset: at,
        symbol_table_hash: 4,
        metadata_count: 1,
        signature_offset: at + 24,
        signature_count: 0,
        section_lengths_offset: at + 24,
        section_lengths_count: 0,
        gc_precompute_offset: at + 24,
        gc_precompute_len: 0,
        merge_scan_offset: at + 24,
        merge_scan_len: 0,
        patch_offset: at + 24,
        patch_len: 0,
    }
    .encode_at(&mut data, 0)
    .unwrap();
    seal_notes(&mut data).unwrap();
    CacheEntryRecord::seal_at(&mut data, 0, None).unwrap();
    (data, at)
}
fn inspect(bytes: &[u8], check: impl FnOnce(&bald_input_cache_format::Loaded<'_>)) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "bald-plain-meta-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, bytes).unwrap();
    {
        let storage = LinkStorage::new();
        let loaded = load(&storage, &path).unwrap();
        check(&loaded);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn marked_and_older_unmarked_rows_round_trip_and_all_bits_are_sealed() {
    for flag in [0, 64, GsymMeta::PLAIN_NATIVE_MEMBER] {
        let row = GsymMeta { len: 1, flags: flag | GsymMeta::NON_DATA_DEFINITION, h: 7, c: 11 };
        let (bytes, at) = cache_image(row);
        inspect(&bytes, |loaded| {
            let entry = &loaded.index[b"x.o".as_slice()];
            assert!(entry.tables_intact(loaded.key_check));
            assert_eq!(entry.meta[0].flags, row.flags);
            assert_eq!((entry.meta[0].len, entry.meta[0].h, entry.meta[0].c), (1, 7, 11));
        });
        let mut corrupt = bytes;
        corrupt[at + 4] ^= GsymMeta::PLAIN_NATIVE_MEMBER as u8;
        inspect(&corrupt, |loaded| {
            assert!(!loaded.index[b"x.o".as_slice()].tables_intact(loaded.key_check));
        });
    }
}

#[test]
fn indexed_native_walk_preserves_complete_rows_and_metadata() {
    for length in 0..40 {
        let name: Vec<_> = (0..length).map(|i| ((i * 73 + length * 11) % 255 + 1) as u8).collect();
        for (info, section) in [(0x12, 1), (0x22, 1), (0x11, 0xfff2), (0x12, 0)] {
            let bytes = object(&name, info, section, b".text", 1, 6);
            let storage = LinkStorage::new();
            let plain = scan_member_retained(&storage, "plain.o", &bytes).unwrap();
            let names = if section == 0 { vec![] } else { vec![name.as_slice()] };
            let (indexed, matches) =
                bald_input_scan::scan_indexed_member(&storage, "indexed.o", &bytes, &names).unwrap();
            assert!(matches);
            assert_eq!(indexed.symbols.len(), plain.symbols.len());
            assert_eq!(indexed.symbols[0].name(), plain.symbols[0].name());
            assert_eq!(bytemuck::cast_slice::<_, u8>(indexed.metadata), bytemuck::cast_slice::<_, u8>(plain.metadata));
            if section != 0 {
                for at in 0..name.len() {
                    let mut wrong = name.clone();
                    wrong[at] ^= 1;
                    let (_, matches) =
                        bald_input_scan::scan_indexed_member(&storage, "changed.o", &bytes, &[&wrong]).unwrap();
                    assert!(!matches, "length {length}, byte {at}");
                }
                for wrong in [b"different".as_slice(), b"f\0suffix"] {
                    let (indexed, matches) =
                        bald_input_scan::scan_indexed_member(&storage, "stale.o", &bytes, &[wrong]).unwrap();
                    assert!(!matches);
                    assert_eq!(indexed.symbols[0].name(), plain.symbols[0].name());
                }
            }
        }
    }
}

#[test]
fn raw_index_requires_exact_count_terminators_and_exhaustion() {
    let bytes = object(b"f", 0x12, 1, b".text", 1, 6);
    let storage = LinkStorage::new();
    for (names, count, expected) in [
        (b"f\0".as_slice(), 1, true),
        (b"f\0", 2, false),
        (b"f\0extra\0", 1, false),
        (b"f", 1, false),
        (b"", 1, false),
        (b"g\0", 1, false),
    ] {
        let (scan, matched) =
            bald_input_scan::scan_raw_indexed_member(&storage, "raw.o", &bytes, names, count).unwrap();
        assert_eq!(matched, expected, "{names:?} count {count}");
        assert!(matches!(scan.symbols, [LazySym::StrongDef(b"f")]));
        assert_ne!(scan.metadata[0].flags & GsymMeta::PLAIN_NATIVE_MEMBER, 0);
    }
}
