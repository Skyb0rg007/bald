#[cfg(test)]
mod tests {
    use bald_binary_read::endian::{ByteOrder, Le};
    use bald_codeview_types::FIRST;

    use bald_codeview_types::Records;
    use bald_codeview_types::Space;

    use bald_codeview_types::Table;

    use crate::types::merge;

    use bald_codeview_types::parse_record;
    use bald_codeview_types::record_crc;
    use bald_codeview_types::record_iter;
    use bald_codeview_types::records;

    use bald_codeview_types::hash_value;
    use bald_codeview_types::stream;

    use bald_codeview_types::u16_at;
    use bald_codeview_types::u32_at;

    use bald_pdb_model::Module;

    use bald_pdb_model::hash_string_v1;
    use bald_pdb_model::push32;

    #[test]
    fn scalar_readers_distinguish_offset_overflow_from_truncation() {
        let bytes = [0xaa, 1, 2, 3, 4];
        assert_eq!(u16_at(&bytes, 1).unwrap(), 0x0201);
        assert_eq!(u32_at(&bytes, 1).unwrap(), 0x0403_0201);
        assert_eq!(u16_at(&bytes, 4).unwrap_err().to_string(), "truncated CodeView u16");
        assert_eq!(u32_at(&bytes, 2).unwrap_err().to_string(), "truncated CodeView u32");
        assert_eq!(u16_at(&bytes, usize::MAX).unwrap_err().to_string(), "CodeView offset overflow");
        assert_eq!(u32_at(&bytes, usize::MAX).unwrap_err().to_string(), "CodeView offset overflow");
    }

    #[test]
    fn record_views_preserve_padding_and_stop_after_malformed_input() {
        let bytes = [2, 0, 1, 0x15, 6, 0, 2, 0x15, 0xaa, 0xf3, 0xf2, 0xf1];
        let views = records(&bytes).unwrap();
        assert_eq!(views, [&bytes[..4], &bytes[4..]]);
        assert_eq!(views[0].as_ptr(), bytes.as_ptr());
        assert_eq!(views[1].as_ptr(), bytes[4..].as_ptr());
        assert!(records(&[]).unwrap().is_empty());

        for (tail, expected) in [
            (&[1, 0][..], "CodeView record is shorter than its header"),
            (&[6, 0, 2, 0x15][..], "truncated CodeView record"),
        ] {
            let mut malformed = bytes.to_vec();
            malformed.extend_from_slice(tail);
            assert_eq!(records(&malformed).unwrap_err().to_string(), expected);
            let mut iter = record_iter(&malformed);
            assert_eq!(iter.next().unwrap().unwrap(), &bytes[..4]);
            assert_eq!(iter.next().unwrap().unwrap(), &bytes[4..]);
            assert_eq!(iter.next().unwrap().unwrap_err().to_string(), expected);
            assert!(iter.next().is_none());
        }
    }

    fn record(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0; 4];
        Le::put_at::<u16>(&mut b, 2, kind);
        b.extend_from_slice(payload);
        for n in (1..=(4 - b.len() % 4) % 4).rev() {
            b.push(0xf0 + n as u8);
        }
        let n = (b.len() - 2) as u16;
        Le::put_at::<u16>(&mut b, 0, n);
        b
    }
    fn section(records: &[Vec<u8>]) -> Vec<u8> {
        let mut b = 4u32.to_le_bytes().to_vec();
        for r in records {
            b.extend_from_slice(r);
        }
        b
    }
    fn module(bytes: &[u8]) -> Module<'_> {
        Module { name: "types.obj".into(), types: bytes, ..Module::default() }
    }
    fn pointer(value: u32) -> Vec<u8> {
        let mut p = value.to_le_bytes().to_vec();
        push32(&mut p, 0x1000c);
        record(0x1002, &p)
    }
    fn precomp(count: u32, signature: u32, path: &str) -> Vec<u8> {
        let mut bytes = FIRST.to_le_bytes().to_vec();
        push32(&mut bytes, count);
        push32(&mut bytes, signature);
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        record(0x1509, &bytes)
    }
    #[test]
    fn precompiled_types_share_maps_independent_of_input_order() {
        let provider = section(&[
            pointer(0x74),
            record(0x1605, b"\0\0\0\0shared-id\0"),
            record(0x0014, &42u32.to_le_bytes()),
            pointer(FIRST),
        ]);
        let consumer =
            section(&[precomp(2, 42, "C:\\old\\pch.obj"), pointer(FIRST), record(0x1605, &[1, 0x10, 0, 0, b'x', 0])]);
        let mut p = module(&provider);
        p.name = "relocated.lib(pch.obj)".into();
        let c = module(&consumer);
        let modules = [c, p];
        let merged = merge(&modules, None).unwrap();
        assert_eq!(merged.types.len(), 2);
        assert_eq!(merged.ids.len(), 2);
        assert_eq!(&merged.maps[0].records[..2], &merged.maps[1].records[..2]);
        assert_eq!(merged.maps[0].records[2], merged.maps[1].records[3]);
        assert!(merged.maps[1].remap(FIRST + 2, Space::Type).is_err());
        assert_eq!(u32_at(merged.ids.get(1).unwrap(), 4).unwrap(), FIRST);
        let states = bald_pdb_incremental_state::state::record(&modules, &merged, &Default::default());
        assert!(states.iter().all(Vec::is_empty));
        // Filename fallback follows Windows spelling after relocation.
        let fallback = section(&[precomp(2, 0, "C:\\old\\PCH.OBJ"), pointer(FIRST)]);
        assert!(
            merge(
                &[module(&fallback), {
                    let mut m = module(&provider);
                    m.name = "lib(pch.obj)".into();
                    m
                }],
                None
            )
            .is_ok()
        );
    }
    #[test]
    fn precompiled_types_drop_a_stale_consumer_even_with_matching_filename_and_count() {
        // As link.exe (LNK4206): the consumer links as if it had no debug
        // information, while the provider's types still merge.
        let consumer = section(&[precomp(1, 99, "C:\\old\\PCH.OBJ"), pointer(FIRST)]);
        let stale = section(&[pointer(0x74), record(0x0014, &42u32.to_le_bytes())]);
        let mut provider = module(&stale);
        provider.name = "relocated.lib(pch.obj)".into();
        let merged = merge(&[module(&consumer), provider], None).unwrap();
        assert_eq!(merged.unusable.len(), 1);
        assert_eq!(merged.unusable[0].0, 0);
        assert!(merged.unusable[0].1.contains("expected 0x63, got 0x2a"), "{:?}", merged.unusable);
        assert!(merged.maps[0].records.is_empty());
        assert!(!merged.maps[1].records.is_empty());

        let unsigned = section(&[pointer(0x74), record(0x0014, &0u32.to_le_bytes())]);
        let mut provider = module(&unsigned);
        provider.name = "relocated.lib(pch.obj)".into();
        assert!(merge(&[module(&consumer), provider], None).is_ok());
    }
    #[test]
    fn precompiled_types_drop_missing_and_reject_mismatched_and_malformed_providers() {
        let provider = section(&[pointer(0x74), record(0x0014, &42u32.to_le_bytes())]);
        let consumer = section(&[precomp(1, 42, "pch.obj"), pointer(FIRST)]);
        let missing = merge(&[module(&consumer)], None).unwrap();
        assert_eq!(missing.unusable.len(), 1);
        assert!(missing.unusable[0].1.contains("no matching PCH object `pch.obj`"), "{:?}", missing.unusable);
        let wrong_count = section(&[precomp(2, 42, "pch.obj")]);
        assert!(merge(&[module(&provider), module(&wrong_count)], None).is_err());
        assert!(merge(&[module(&provider), module(&provider), module(&consumer)], None).is_err());
        for records in [
            vec![record(0x0014, &[])],
            vec![record(0x0014, &42u32.to_le_bytes()), record(0x0014, &43u32.to_le_bytes())],
            vec![pointer(FIRST + 1), record(0x0014, &42u32.to_le_bytes())],
        ] {
            assert!(merge(&[module(&section(&records))], None).is_err());
        }
        let private_ref = section(&[pointer(FIRST + 2), record(0x0014, &42u32.to_le_bytes()), pointer(0x74)]);
        assert!(merge(&[module(&private_ref), module(&consumer)], None).is_err());
        let mut invalid_start = consumer;
        Le::put_at::<u32>(&mut invalid_start, 8, FIRST + 1);
        assert!(merge(&[module(&provider), module(&invalid_start)], None).is_err());
    }
    #[test]
    fn gathered_type_stream_round_trips_and_rejects_inconsistent_headers() {
        let mut records = Records::default();
        records.push(&pointer(0x74)).unwrap();
        records.push(&pointer(FIRST)).unwrap();
        let (bytes, hashes) = stream(records, 7).unwrap();
        let rebuilt = stream(Records::from_stream(bytes.clone()).unwrap(), 7).unwrap();
        assert_eq!(rebuilt, (bytes.clone(), hashes));
        let mut bad = bytes.clone();
        Le::put_at::<u32>(&mut bad, 16, (bytes.len() - 55) as u32);
        assert!(Records::from_stream(bad).is_err());
        let mut bad = bytes.clone();
        Le::put_at::<u32>(&mut bad, 12, FIRST + 3);
        assert!(Records::from_stream(bad).is_err());
        let mut bad = bytes;
        bad.pop();
        assert!(Records::from_stream(bad).is_err());
    }

    #[test]
    fn compact_type_metadata_preserves_maximum_record_offsets() {
        let mut bytes = vec![0; u16::MAX as usize + 2];
        let count = (bytes.len() - 8) / 4;
        Le::put_at::<u16>(&mut bytes, 0, u16::MAX);
        Le::put_at::<u16>(&mut bytes, 2, 0x1201);
        Le::put_at::<u32>(&mut bytes, 4, count as u32);
        let mut references = Vec::new();
        let record = parse_record(&bytes, &mut references).unwrap();
        assert_eq!(record.references(&references).len(), count);
        assert_eq!(usize::from(references.last().unwrap().at), 8 + (count - 1) * 4);
        assert!(references.last().unwrap().at > 32767);
        bytes.push(0);
        assert!(parse_record(&bytes, &mut Vec::new()).is_err());
    }

    #[test]
    fn parallel_grouping_matches_scalar_on_permuted_shared_type_dags() {
        // Cross the grouping batch boundary as well as source boundaries.
        const RECORDS: u32 = 1024;
        let mut random = 7u32;
        let sections: Vec<_> = (0..32)
            .map(|module_index| {
                let mut input = Vec::new();
                let mut type_indices = Vec::new();
                let mut id_indices = Vec::new();
                for i in 0..RECORDS {
                    random = random.wrapping_mul(1664525).wrapping_add(1013904223);
                    let is_id = i % 5 == 0;
                    let candidates = if is_id { &id_indices } else { &type_indices };
                    let target: u32 = if candidates.is_empty() {
                        if is_id { 0 } else { 0x74 }
                    } else {
                        candidates[random as usize % candidates.len()]
                    };
                    let mut bytes = if is_id {
                        let mut payload = target.to_le_bytes().to_vec();
                        payload.extend_from_slice(format!("scope_{}\0", i % 7).as_bytes());
                        record(0x1605, &payload)
                    } else {
                        pointer(target)
                    };
                    if module_index % 2 != 0 && target >= FIRST {
                        Le::put_at::<u32>(&mut bytes, 4, FIRST + RECORDS - 1 - (target - FIRST));
                    }
                    input.push(bytes);
                    if is_id {
                        id_indices.push(FIRST + i);
                    } else {
                        type_indices.push(FIRST + i);
                    }
                }
                if module_index % 2 != 0 {
                    input.reverse();
                }
                section(&input)
            })
            .collect();
        let modules: Vec<_> = sections.iter().map(|bytes| module(bytes)).collect();
        // The test build compares every parallel map and output byte against
        // the scalar implementation inside merge().
        let merged = merge(&modules, None).unwrap();
        assert_eq!(merged.maps.len(), modules.len());
        assert!(merged.types.len() < 32 * RECORDS as usize * 4 / 5);
    }

    #[test]
    fn packed_types_preserve_collision_distinctions_and_wire_records() {
        let a = pointer(0x74);
        let b = pointer(0x75);
        let mut table = Table::default();
        assert_eq!(table.insert_hashed(&a, 0).unwrap(), FIRST);
        assert_eq!(table.insert_hashed(&b, 0).unwrap(), FIRST + 1);
        assert_eq!(table.insert_hashed(&a, 0).unwrap(), FIRST);
        assert_eq!(table.records.len(), 2);
        assert!(table.records.get(2).is_none());
        let (stream, _) = stream(table.records, 7).unwrap();
        assert_eq!(&stream[56..], [a, b].concat());
        assert_eq!(u32_at(&stream, 12).unwrap(), FIRST + 2);
        assert_eq!(u32_at(&stream, 16).unwrap() as usize, stream.len() - 56);
    }
    #[test]
    fn deduplicates_after_remapping_and_separates_item_ids() {
        let args = record(0x1201, &0u32.to_le_bytes());
        let mut proc = 0x74u32.to_le_bytes().to_vec();
        push32(&mut proc, 0);
        push32(&mut proc, FIRST);
        let proc = record(0x1008, &proc);
        let mut id = vec![0; 4];
        push32(&mut id, FIRST + 1);
        id.extend_from_slice(b"function\0");
        let a = section(&[args.clone(), proc.clone(), record(0x1601, &id)]);
        let mut shifted_proc = proc;
        Le::put_at::<u32>(&mut shifted_proc, 12, FIRST + 1);
        Le::put_at::<u32>(&mut id, 4, FIRST + 2);
        let b = section(&[pointer(0x74), args, shifted_proc, record(0x1601, &id)]);
        let merged = merge(&[module(&a), module(&b)], None).unwrap();
        assert_eq!(merged.types.len(), 3);
        assert_eq!(merged.ids.len(), 1);
        assert_eq!(merged.maps[0].records[1].value, merged.maps[1].records[2].value);
        assert_eq!(merged.maps[1].records[3].space, Space::Id);
        assert_eq!(u32_at(&merged.ids[0], 8).unwrap(), merged.maps[0].records[1].value);
    }
    #[test]
    fn accepts_forward_edges_but_rejects_bad_indices() {
        let a = section(&[pointer(FIRST + 1), pointer(0x74)]);
        let merged = merge(&[module(&a)], None).unwrap();
        assert_eq!(u32_at(&merged.types[1], 4).unwrap(), FIRST);
        assert!(merge(&[module(&section(&[pointer(FIRST + 7)]))], None).is_err());
    }
    /// link.exe links MSVC objects whose type graphs contain cycles. Records
    /// the DFS reaches before a cycle still deduplicate; the rest keep their
    /// input order and reference each other by their new indices.
    #[test]
    fn merges_cyclic_type_graphs_as_link_exe_does() {
        let int = section(&[pointer(0x74)]);
        let itself = section(&[pointer(FIRST)]);
        let merged = merge(&[module(&int), module(&itself)], None).unwrap();
        assert_eq!(merged.types.len(), 2);
        assert_eq!(merged.maps[1].records[0].value, FIRST + 1);
        assert_eq!(u32_at(&merged.types[1], 4).unwrap(), FIRST + 1);

        let mutual = section(&[pointer(0x74), pointer(FIRST + 2), pointer(FIRST + 1), pointer(FIRST)]);
        let merged = merge(&[module(&int), module(&mutual)], None).unwrap();
        let map: Vec<u32> = merged.maps[1].records.iter().map(|index| index.value).collect();
        assert_eq!(map, [FIRST, FIRST + 1, FIRST + 2, FIRST + 3]);
        assert_eq!(merged.types.len(), 4);
        for (i, target) in [(1, FIRST + 2), (2, FIRST + 1), (3, FIRST)] {
            assert_eq!(u32_at(&merged.types[i], 4).unwrap(), target, "type {i}");
        }
        // A later module still deduplicates against records merged before the cycle.
        let merged = merge(&[module(&mutual), module(&int)], None).unwrap();
        assert_eq!(merged.maps[1].records[0].value, FIRST);
        assert_eq!(merged.types.len(), 4);

        // An identical cycle deduplicates as a unit, wherever it sits in its
        // object, and records outside it deduplicate as usual.
        let shifted = section(&[pointer(FIRST + 1), pointer(FIRST), pointer(0x74), pointer(FIRST + 2)]);
        let merged = merge(&[module(&mutual), module(&shifted)], None).unwrap();
        assert_eq!(merged.types.len(), 4);
        let map: Vec<u32> = merged.maps[1].records.iter().map(|index| index.value).collect();
        assert_eq!(map, [FIRST + 1, FIRST + 2, FIRST, FIRST + 3]);

        // The same records forming a different cycle do not.
        let reversed = section(&[pointer(0x74), pointer(FIRST + 2), pointer(FIRST + 3), pointer(FIRST + 1)]);
        let merged = merge(&[module(&mutual), module(&reversed)], None).unwrap();
        assert_eq!(merged.types.len(), 7);
    }
    /// Random type graphs with cycles, forward edges and shared subgraphs:
    /// the parallel merger handles them itself, agrees with the scalar
    /// merger (`merge` asserts that in tests), and every output record is
    /// its input remapped. Identical objects add no records.
    #[test]
    fn random_cyclic_graphs_merge_alike_in_both_mergers() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for _ in 0..300 {
            let graph = |random: &mut dyn FnMut(u64) -> u64, len: u64| -> Vec<Vec<u8>> {
                (0..len)
                    .map(|_| match random(4) {
                        0 => pointer(0x74 + random(3) as u32),
                        1 => {
                            let count = 1 + random(3) as u32;
                            let mut args = count.to_le_bytes().to_vec();
                            for _ in 0..count {
                                push32(&mut args, FIRST + random(len) as u32);
                            }
                            record(0x1201, &args)
                        }
                        _ => pointer(FIRST + random(len) as u32),
                    })
                    .collect()
            };
            let len = 1 + random(8);
            let shared = section(&graph(&mut random, len));
            let mut sections = vec![shared.clone()];
            for _ in 0..1 + random(4) {
                let len = 1 + random(8);
                sections.push(if random(2) == 0 { shared.clone() } else { section(&graph(&mut random, len)) });
            }
            let modules: Vec<_> = sections.iter().map(|s| module(s)).collect();
            let merged = merge(&modules, None).unwrap();
            let sources: Vec<_> =
                modules.iter().map(|m| bald_pdb_model::TypeSource { name: &m.name, types: m.types }).collect();
            let parallel = bald_pdb_type_parallel::merge_with_servers(&sources, None, &[], &mut |_| {}).unwrap();
            assert!(parallel.is_some(), "the parallel merger fell back");
            let unique: std::collections::HashSet<&Vec<u8>> = sections.iter().collect();
            if unique.len() == 1 {
                let alone = merge(&modules[..1], None).unwrap();
                assert_eq!(merged.types.len(), alone.types.len());
            }
            for (section, map) in sections.iter().zip(&merged.maps) {
                for (i, raw) in records(&section[4..]).unwrap().into_iter().enumerate() {
                    let mut refs = Vec::new();
                    parse_record(raw, &mut refs).unwrap();
                    let mut expected = raw.to_vec();
                    for r in &refs {
                        let value = map.remap(u32_at(raw, r.at as usize).unwrap(), r.space).unwrap();
                        Le::put_at::<u32>(&mut expected, r.at as usize, value);
                    }
                    assert_eq!(&merged.types[(map.records[i].value - FIRST) as usize], expected.as_slice());
                }
            }
        }
    }
    #[test]
    fn rejects_unknown_truncated_and_cross_namespace_records() {
        let mut id = vec![0; 4];
        id.extend_from_slice(b"name\0");
        let records = section(&[record(0x1605, &id), pointer(FIRST)]);
        assert!(format!("{:#}", merge(&[module(&records)], None).err().unwrap()).contains("namespace"));
        for kind in [0xffff, 0x1515, 0x1509, 0x1001, 0x1505, 0x1203] {
            let bad = section(&[record(kind, &[0xff, 0xff])]);
            assert!(merge(&[module(&bad)], None).is_err(), "kind {kind:x}");
        }
        let data = section(&[pointer(0x74)]);
        for end in 1..data.len() {
            if end != 4 {
                assert!(merge(&[module(&data[..end])], None).is_err(), "length {end}");
            }
        }
    }
    #[test]
    fn field_list_references_include_continuations_and_member_types() {
        let mut fields = Vec::new();
        fields.extend_from_slice(&0x150du16.to_le_bytes());
        fields.extend_from_slice(&3u16.to_le_bytes());
        push32(&mut fields, FIRST);
        fields.extend_from_slice(&0u16.to_le_bytes());
        fields.extend_from_slice(b"x\0");
        fields.extend_from_slice(&0x1404u16.to_le_bytes());
        fields.extend_from_slice(&0u16.to_le_bytes());
        push32(&mut fields, FIRST + 1);
        let input = section(&[pointer(0x74), record(0x1203, &[]), record(0x1203, &fields)]);
        let merged = merge(&[module(&input)], None).unwrap();
        assert_eq!(u32_at(&merged.types[2], 8).unwrap(), FIRST);
        assert_eq!(u32_at(&merged.types[2], 20).unwrap(), FIRST + 1);
    }
    /// LF_UNION2 has 32-bit properties and its field list ahead of the
    /// member count, which in these records is a numeric leaf, as in
    /// LF_STRUCTURE2: the name follows it, whatever its width.
    #[test]
    fn msvc_union2_and_long_member_counts_name_their_types() {
        let mut union = 0x200u32.to_le_bytes().to_vec();
        push32(&mut union, 0);
        union.extend_from_slice(&[0x02, 0x80, 0x00, 0x90]); // LF_USHORT 0x9000
        union.extend_from_slice(&8u16.to_le_bytes());
        union.extend_from_slice(b"U\0.?ATU@@\0");
        let mut structure = 0x200u32.to_le_bytes().to_vec();
        for _ in 0..3 {
            push32(&mut structure, 0);
        }
        structure.extend_from_slice(&[0x02, 0x80, 0x00, 0x90]);
        structure.extend_from_slice(&4u16.to_le_bytes());
        structure.extend_from_slice(b"T\0.?AUT@@\0");
        let input = section(&[record(0x160a, &union), record(0x1609, &structure)]);
        let merged = merge(&[module(&input)], None).unwrap();
        assert_eq!(hash_value(&merged.types[0]).unwrap(), hash_string_v1(b"U") % 0x3ffff);
        assert_eq!(hash_value(&merged.types[1]).unwrap(), hash_string_v1(b"T") % 0x3ffff);
    }
    /// MSVC 2019 and later describe classes and structures with
    /// LF_CLASS2/LF_STRUCTURE2 (32-bit properties, then the field list,
    /// derivation list and vtable shape, then the member count): their
    /// references remap, and the hash stream files them by name, as it
    /// does LF_STRUCTURE.
    #[test]
    fn msvc_structure2_records_remap_and_hash_by_name() {
        let mut fields = Vec::new();
        fields.extend_from_slice(&0x150du16.to_le_bytes());
        fields.extend_from_slice(&3u16.to_le_bytes());
        push32(&mut fields, 0x74);
        fields.extend_from_slice(&0u16.to_le_bytes());
        fields.extend_from_slice(b"x\0");
        let structure = |field_list: u32| {
            let mut udt = 0x200u32.to_le_bytes().to_vec();
            push32(&mut udt, field_list);
            push32(&mut udt, 0);
            push32(&mut udt, 0);
            udt.extend_from_slice(&1u16.to_le_bytes());
            udt.extend_from_slice(&4u16.to_le_bytes());
            udt.extend_from_slice(b"S\0.?AUS@@\0");
            record(0x1609, &udt)
        };
        let a = section(&[record(0x1203, &fields), structure(FIRST)]);
        let b = section(&[pointer(0x74), record(0x1203, &fields), structure(FIRST + 1)]);
        let merged = merge(&[module(&a), module(&b)], None).unwrap();
        assert_eq!(merged.types.len(), 3);
        assert_eq!(merged.maps[0].records[1].value, merged.maps[1].records[2].value);
        assert_eq!(u32_at(&merged.types[1], 8).unwrap(), merged.maps[1].records[1].value);
        assert_eq!(hash_value(&merged.types[1]).unwrap(), hash_string_v1(b"S") % 0x3ffff);
    }
    #[test]
    fn crc_matches_pdb_jamcrc_zero_seed() {
        // Independent bit-at-a-time reference exercises the table implementation.
        let bytes = b"CodeView type record";
        let mut value = 0u32;
        for &b in bytes {
            value ^= b as u32;
            for _ in 0..8 {
                value = if value & 1 == 1 { (value >> 1) ^ 0xedb88320 } else { value >> 1 };
            }
        }
        assert_eq!(record_crc(bytes), value);
    }
}
