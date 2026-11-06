use bald_input_name::{NameHashContext, NameHashKeys};
use bald_input_parse::parse_object;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::GlobalId;
use bald_resolve_types::{NSHARDS, Resolution, Shard, intern_alias, intern_extra};
use bald_symbol_insertion::{Insertion, insertion_ranks};
use rayon::ThreadPoolBuilder;

fn resolution<'a>(keys: &'a NameHashKeys, storage: &'a LinkStorage) -> Resolution<'a> {
    Resolution {
        lld_symbol_ranks: Vec::new(),
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        name_hash_keys: keys,
        globals: Vec::new(),
        file_globals: Vec::new(),
        shards: (0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(storage))).collect(),
        start_stop_defined: Vec::new(),
        start_stop_renamed: Vec::new(),
        linker_aliases: Vec::new(),
        defsym_aliases: Vec::new(),
        has_common: false,
        undefined: Vec::new(),
        undefined_tail: 0,
        positional_history: Vec::new(),
        strong_dynamic_references: Vec::new(),
        absolute_assigned: Vec::new(),
        fixed_assigned: Vec::new(),
        moving_absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        rejected_symbols: Default::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: Default::default(),
        discarded_dynamic_sizes: Default::default(),
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
    }
}

fn member() -> Vec<u8> {
    let names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut bytes = vec![0; 480 + names.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&5u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&4u16.to_le_bytes());
    for (index, name, kind, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, 72, 8),
        (3, 15, 3, 464, 14, 1),
        (4, 23, 3, 480, names.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
    }
    bytes[136..144].copy_from_slice(&6u64.to_le_bytes());
    bytes[232..236].copy_from_slice(&3u32.to_le_bytes());
    bytes[236..240].copy_from_slice(&1u32.to_le_bytes());
    bytes[248..256].copy_from_slice(&24u64.to_le_bytes());
    bytes[416..420].copy_from_slice(&1u32.to_le_bytes());
    bytes[420] = 0x10;
    bytes[422..424].copy_from_slice(&1u16.to_le_bytes());
    bytes[432..440].copy_from_slice(&4u64.to_le_bytes());
    bytes[440..444].copy_from_slice(&5u32.to_le_bytes());
    bytes[444] = 0x10;
    bytes[464..478].copy_from_slice(b"\0foo\0external\0");
    bytes[480..].copy_from_slice(names);
    bytes
}

#[test]
fn worker_count_preserves_leading_alias_duplicate_and_fallback_order() {
    for workers in [1, 4] {
        let ranks = ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            let storage = LinkStorage::new();
            let context = NameHashContext::default();
            let keys = context.keys();
            let mut file_globals = Vec::new();
            let mut resolution = resolution(keys, &storage);
            let ids: Vec<_> = [b"last".as_slice(), b"first", b"leading", b"fallback"]
                .into_iter()
                .map(|name| intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name))
                .collect();
            intern_alias(&mut resolution.shards, keys, b"alias", ids[1]);
            file_globals.extend([ids[3], ids[0], ids[1], ids[2]]);
            resolution.file_globals.push(&mut file_globals);
            let names = [
                (0, b"first".as_slice(), Insertion::Defined, None),
                (0, b"alias", Insertion::StrongUndef, None),
                (1, b"missing", Insertion::StrongUndef, None),
                (2, b"last", Insertion::Defined, None),
            ];
            insertion_ranks(
                &resolution,
                [b"leading".as_slice(), b"absent-root"].into_iter(),
                &names,
                &[],
                std::iter::empty(),
            )
        });
        assert_eq!(ranks, [2, 1, 0, 3], "workers={workers}");
    }
}

#[test]
fn selected_member_ranks_its_unindexed_reference_before_the_next_input() {
    for workers in [1, 4] {
        let ranks = ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            let storage = LinkStorage::new();
            // The parse-time hashes of the member's globals use the storage's keys.
            let keys = storage.name_hash().keys();
            let mut file_globals = Vec::new();
            let mut resolution = resolution(keys, &storage);
            let ids: Vec<GlobalId> = [b"foo".as_slice(), b"external", b"next"]
                .into_iter()
                .map(|name| intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name))
                .collect();
            file_globals.extend(ids);
            resolution.file_globals.push(&mut file_globals);
            let bytes = member();
            let file = parse_object(&storage, "member.o", &bytes).unwrap();
            let names = [
                (0, b"foo".as_slice(), Insertion::Lazy, None),
                (1, b"foo", Insertion::StrongUndef, None),
                (1, b"next", Insertion::Defined, None),
            ];
            insertion_ranks(&resolution, std::iter::empty(), &names, &[(0, file)], [b"foo".as_slice()].into_iter())
        });
        assert_eq!(ranks, [0, 1, 2], "workers={workers}");
    }
}

#[test]
fn nested_extraction_inserts_every_parent_name_before_the_child() {
    for workers in [1, 4] {
        let ranks = ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            let storage = LinkStorage::new();
            let keys = storage.name_hash().keys();
            let mut resolution = resolution(keys, &storage);
            let ids: Vec<_> = [b"foo".as_slice(), b"external", b"tail", b"leaf"]
                .into_iter()
                .map(|name| intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name))
                .collect();
            let mut globals = ids;
            resolution.file_globals.push(&mut globals);
            let bytes = member();
            let parsed = parse_object(&storage, "member.o", &bytes).unwrap();
            let mut parent_symbols = parsed.symbols.to_vec();
            let mut tail = parent_symbols[1];
            tail.st_name = 14;
            parent_symbols.push(tail);
            let parent = bald_input_types::ObjectFile {
                symbols: &parent_symbols,
                strtab: b"\0foo\0external\0tail\0",
                gsym_meta: &[],
                ..parsed.clone()
            };
            let mut child_symbols = parsed.symbols.to_vec();
            child_symbols[2].st_name = 10;
            let child = bald_input_types::ObjectFile {
                symbols: &child_symbols,
                strtab: b"\0external\0leaf\0",
                gsym_meta: &[],
                ..parsed.clone()
            };
            let names = [
                (0, b"foo".as_slice(), Insertion::StrongUndef, None),
                (1, b"external", Insertion::Lazy, None),
                (1, b"foo", Insertion::Lazy, None),
            ];
            insertion_ranks(&resolution, std::iter::empty(), &names, &[(1, &parent), (1, &child)], std::iter::empty())
        });
        assert_eq!(ranks, [0, 1, 2, 3], "workers={workers}");
    }
}

// Three globals exercise a parent definition after the reference that loads
// its child; both the serial and epoch replay must insert it before the child.
fn ranked_object(symbols: &[(&[u8], bool)]) -> Vec<u8> {
    let sections = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut strings = vec![0];
    let offsets: Vec<_> = symbols
        .iter()
        .map(|(name, _)| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name);
            strings.push(0);
            offset
        })
        .collect();
    let sym_size = (symbols.len() + 1) * 24;
    let str_at = 392 + sym_size;
    let names_at = str_at + strings.len();
    let mut bytes = vec![0; names_at + sections.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 5), (62, 4)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, name, kind, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, sym_size as u64, 8),
        (3, 15, 3, str_at as u64, strings.len() as u64, 1),
        (4, 23, 3, names_at as u64, sections.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
    }
    bytes[136..144].copy_from_slice(&6u64.to_le_bytes());
    bytes[232..236].copy_from_slice(&3u32.to_le_bytes());
    bytes[236..240].copy_from_slice(&1u32.to_le_bytes());
    bytes[248..256].copy_from_slice(&24u64.to_le_bytes());
    for (i, ((_, undefined), offset)) in symbols.iter().zip(offsets).enumerate() {
        let at = 392 + (i + 1) * 24;
        bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 4] = 0x10;
        bytes[at + 6..at + 8].copy_from_slice(&u16::from(!undefined).to_le_bytes());
    }
    bytes[str_at..names_at].copy_from_slice(&strings);
    bytes[names_at..].copy_from_slice(sections);
    bytes
}

#[test]
fn nested_member_follows_all_parent_names_with_serial_and_parallel_replay() {
    for workers in [1, 4] {
        let ranks = ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            let storage = LinkStorage::new();
            let keys = storage.name_hash().keys();
            let mut resolution = resolution(keys, &storage);
            let mut ids: Vec<_> = [b"foo".as_slice(), b"external", b"parent_tail", b"child_tail", b"next"]
                .into_iter()
                .map(|name| intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name))
                .collect();
            resolution.file_globals.push(&mut ids);
            let parent_bytes = ranked_object(&[(b"foo", false), (b"external", true), (b"parent_tail", false)]);
            let child_bytes = ranked_object(&[(b"external", false), (b"child_tail", false)]);
            let parent = parse_object(&storage, "parent.o", &parent_bytes).unwrap();
            let child = parse_object(&storage, "child.o", &child_bytes).unwrap();
            let names = [
                (0, b"foo".as_slice(), Insertion::Lazy, None),
                (0, b"external", Insertion::Lazy, None),
                (1, b"foo", Insertion::StrongUndef, None),
                (2, b"next", Insertion::Defined, None),
            ];
            insertion_ranks(&resolution, std::iter::empty(), &names, &[(0, parent), (0, child)], std::iter::empty())
        });
        assert_eq!(ranks, [0, 1, 2, 3, 4], "workers={workers}");
    }
}

#[test]
fn resolved_reference_uses_its_default_version_global() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut resolution = resolution(keys, &storage);
    let external = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, b"external");
    let versioned = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, b"foo@@V2");
    // Resolution has folded the earlier plain reference into the later
    // default-version definition. Its original hash no longer names a row.
    let mut bytes = member();
    bytes[422..424].copy_from_slice(&0u16.to_le_bytes());
    let file = parse_object(&storage, "reference.o", &bytes).unwrap();
    let mut globals = vec![versioned, external];
    resolution.file_globals.push(&mut globals);
    let insertions = bald_symbol_insertion::names(&storage, &[bald_input_types::RawInput::Object(file)]);
    let ranks = bald_symbol_insertion::plan(
        &resolution,
        (Some(&[file]), &[]),
        std::iter::empty(),
        &insertions,
        &[],
        std::iter::empty(),
    )
    .replay(false)
    .finish(&resolution);
    assert_eq!(ranks, [1, 0]);
}
