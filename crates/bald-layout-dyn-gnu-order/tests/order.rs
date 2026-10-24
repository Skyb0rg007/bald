use bald_elf_hash::GnuHashShape;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_gnu_order::{DynsymTables, order};
use bald_layout_types::{
    CopyAlias, CopyRelocationId, DynStringOffset, DynamicSymbolHash, DynsymMap,
};

#[test]
fn aliases_prefixes_hash_ties_and_parallel_tables_match_stable_reference() {
    for count in [0usize, 1, 7, 8, 32, 256, 1027, 1028] {
        for cached in [false, true] {
            for dense in [false, true] {
                let prefix = 3;
                let aliases_count = count.min(3);
                let globals = prefix + count - aliases_count;
                let mut strings = vec![0];
                let mut offsets = Vec::new();
                let mut reference_hashes = Vec::new();
                for i in 0..globals + aliases_count {
                    // Distinct pairs have identical GNU hashes: 33*'a'+'b' = 33*'b'+'A'.
                    let name = format!(
                        "export_{}_{suffix}",
                        i / 2,
                        suffix = if i % 2 == 0 { "ab" } else { "bA" }
                    );
                    offsets.push(DynStringOffset::from_usize_unchecked(strings.len()));
                    strings.extend_from_slice(name.as_bytes());
                    strings.push(0);
                    reference_hashes.push(name.bytes().fold(5381u32, |h, b| {
                        h.wrapping_mul(33).wrapping_add(u32::from(b))
                    }));
                }
                let mut ids: Vec<_> = (0..globals).map(GlobalId::from_usize_unchecked).collect();
                let mut names = offsets[..globals].to_vec();
                let mut hashes = if cached {
                    reference_hashes
                        .iter()
                        .map(|&h| DynamicSymbolHash::from((0, h)))
                        .collect()
                } else {
                    Vec::new()
                };
                let mut map = DynsymMap::default();
                if dense {
                    map.make_dense(globals);
                }
                for (i, &id) in ids.iter().enumerate() {
                    map.insert(id, DynamicSymbolId::from_usize_unchecked(i + 1));
                }
                let mut aliases: Vec<_> = (0..aliases_count)
                    .map(|i| CopyAlias {
                        name: offsets[globals + i],
                        copy: CopyRelocationId::from_usize_unchecked(i),
                        index: DynamicSymbolId::from_u32(0),
                        sym_type: 1,
                        weak: i % 2 == 0,
                        copy_record: false,
                        size: 4 + i as u64,
                    })
                    .collect();
                let original_aliases = aliases.clone();
                let mut versions: Vec<_> =
                    (0..globals + aliases_count + 1).map(|i| i as u16).collect();
                let shape = GnuHashShape::new(count as u32, 32);
                let mut expected: Vec<_> = (0..count).collect();
                expected.sort_by_key(|&i| reference_hashes[prefix + i] % shape.nbucket);
                order(
                    DynsymTables {
                        dynstr: &strings,
                        dynsyms: &mut ids,
                        name_offsets: &mut names,
                        hashes: &mut hashes,
                        map: &mut map,
                        aliases: &mut aliases,
                        versym: &mut versions,
                        symoffset: DynamicSymbolId::from_usize_unchecked(prefix + 1),
                    },
                    true,
                    false,
                );
                assert_eq!(
                    &ids[..prefix],
                    &[
                        GlobalId::from_u32(0),
                        GlobalId::from_u32(1),
                        GlobalId::from_u32(2)
                    ]
                );
                let expected_globals: Vec<_> = expected
                    .iter()
                    .filter(|&&p| p < globals - prefix)
                    .map(|&p| GlobalId::from_usize_unchecked(prefix + p))
                    .collect();
                assert_eq!(&ids[prefix..], expected_globals);
                for (i, &id) in ids.iter().enumerate() {
                    assert_eq!(names[i], offsets[id.index()]);
                }
                let mut alias = 0;
                for (rank, &position) in expected.iter().enumerate() {
                    let dynamic = DynamicSymbolId::from_usize_unchecked(prefix + rank + 1);
                    if position < globals - prefix {
                        assert_eq!(
                            map.get(GlobalId::from_usize_unchecked(prefix + position)),
                            Some(dynamic)
                        );
                    } else {
                        let mut wanted = original_aliases[position - (globals - prefix)];
                        wanted.index = dynamic;
                        assert_eq!(aliases[alias], wanted);
                        alias += 1;
                    }
                    assert_eq!(versions[prefix + rank + 1], (prefix + position + 1) as u16);
                    if !hashes.is_empty() {
                        assert_eq!(
                            hashes[prefix + rank].gnu,
                            reference_hashes[prefix + position]
                        );
                    }
                }
            }
        }
    }
}
