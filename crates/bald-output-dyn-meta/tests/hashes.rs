use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::Sym;
use bald_elf_hash::{GNU_HASH_SHIFT2, GnuHashShape};
use bald_elf_types::Arch;
use bald_input_types::DynamicSymbolId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::DynamicSymbolHash;
use bald_output_dyn_meta::{HashLayout, write_hash_tables};

fn hash(name: &[u8]) -> u32 {
    name.iter().fold(5381u32, |h, &b| {
        h.wrapping_mul(33).wrapping_add(u32::from(b))
    })
}

fn section(size: usize) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: Box::default(),
        flags: 0,
        sh_type: 0,
        align: 1,
        size: size as u64,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(13),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn gnu_tables_match_independent_bucket_groups_with_reused_output() {
    for count in [0, 1, 2, 7, 8, 31, 32, 127, 4096] {
        for word in [4, 8] {
            let shape = GnuHashShape::new(count, word * 8);
            let mut names: Vec<_> = (0..count)
                .map(|i| {
                    format!(
                        "name_{:08x}_{}",
                        i.wrapping_mul(7919),
                        "x".repeat((i % 65) as usize)
                    )
                })
                .collect();
            names.sort_by_key(|n| hash(n.as_bytes()) % shape.nbucket);
            let mut dynstr = vec![0];
            let mut symbols = vec![Sym {
                st_name: 0,
                st_info: 0,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            }];
            let mut hashes = Vec::new();
            // Non-exported imports and a trailing symbol exercise hash-index offsets.
            for name in ["import1", "import2", "import3"]
                .into_iter()
                .chain(names.iter().map(String::as_str))
                .chain(["not_hashed"])
            {
                let offset = dynstr.len() as u32;
                dynstr.extend_from_slice(name.as_bytes());
                dynstr.push(0);
                symbols.push(Sym {
                    st_name: offset,
                    st_info: 0,
                    st_other: 0,
                    st_shndx: 0,
                    st_value: 0,
                    st_size: 0,
                });
                hashes.push(DynamicSymbolHash::from((0, hash(name.as_bytes()))));
            }
            let size = shape.table_size(count, u64::from(word)) as usize;
            let sections = [section(size)];
            let mut expected = vec![0xa5; 13 + size + 11];
            let table = &mut expected[13..13 + size];
            table.fill(0);
            let store = |out: &mut [u8], at: usize, value: u32| {
                out[at..at + 4].copy_from_slice(&value.to_le_bytes())
            };
            for (i, value) in [shape.nbucket, 4, shape.mask_words, GNU_HASH_SHIFT2]
                .into_iter()
                .enumerate()
            {
                store(table, i * 4, value);
            }
            let buckets_at = 16 + word as usize * shape.mask_words as usize;
            let chains_at = buckets_at + 4 * shape.nbucket as usize;
            let mut groups = vec![Vec::new(); shape.nbucket as usize];
            let mut bloom = vec![0u64; shape.mask_words as usize];
            for (i, name) in names.iter().enumerate() {
                let h = hash(name.as_bytes());
                groups[(h % shape.nbucket) as usize].push((i, h));
                let width = word * 8;
                bloom[(h / width) as usize % shape.mask_words as usize] |=
                    (1u64 << (h % width)) | (1u64 << ((h >> GNU_HASH_SHIFT2) % width));
            }
            for (bucket, group) in groups.iter().enumerate() {
                if let Some(&(first, _)) = group.first() {
                    store(table, buckets_at + bucket * 4, first as u32 + 4);
                }
                for (position, &(i, h)) in group.iter().enumerate() {
                    store(
                        table,
                        chains_at + i * 4,
                        (h & !1) | u32::from(position + 1 == group.len()),
                    );
                }
            }
            for (i, value) in bloom.into_iter().enumerate() {
                let start = 16 + i * word as usize;
                table[start..start + word as usize]
                    .copy_from_slice(&value.to_le_bytes()[..word as usize]);
            }
            for cached in [false, true] {
                let layout = HashLayout {
                    arch: if word == 4 { Arch::X86 } else { Arch::X86_64 },
                    outsecs: &sections,
                    dynstr: &dynstr,
                    dynsym_hashes: if cached { &hashes } else { &[] },
                    hash_sec: None,
                    gnu_hash_sec: Some(OutputSectionId::from_u32(0)),
                    gnu_hash_symoffset: DynamicSymbolId::from_u32(4),
                    gnu_hash_nexports: count,
                };
                let mut actual = vec![0xa5; expected.len()];
                write_hash_tables(&mut actual, layout, &symbols).unwrap();
                assert_eq!(
                    actual, expected,
                    "count={count} word={word} cached={cached}"
                );
                // Empty buckets and old chain terminators must also be rewritten.
                actual[13..13 + size].fill(0xff);
                write_hash_tables(&mut actual, layout, &symbols).unwrap();
                assert_eq!(actual, expected);
                if count >= 8 {
                    let mut unordered = hashes.clone();
                    unordered[3..3 + count as usize].reverse();
                    assert!(
                        write_hash_tables(
                            &mut actual,
                            HashLayout {
                                dynsym_hashes: &unordered,
                                ..layout
                            },
                            &symbols
                        )
                        .unwrap_err()
                        .to_string()
                        .contains("not ordered by bucket")
                    );
                }
            }
        }
    }
}
