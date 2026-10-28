use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::build;

const BASE: &[u8] = include_bytes!("fixtures/resource-relocations.bin");
fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}
fn put(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}
fn pointers(bytes: &[u8]) -> Vec<usize> {
    let raw = word(bytes, 40);
    let names = word(bytes, raw + 20) & 0x7fff_ffff;
    (0..4)
        .map(|i| raw + (word(bytes, raw + names + 20 + i * 8) & 0x7fff_ffff) + 20)
        .collect()
}
fn changed(leaves: &[usize], records: &[usize]) -> Vec<u8> {
    let mut bytes = BASE.to_vec();
    let ptrs = pointers(BASE);
    for (i, &leaf) in leaves.iter().enumerate() {
        put(&mut bytes, ptrs[i], word(BASE, ptrs[leaf]));
    }
    let relocations = word(BASE, 44);
    for (i, &record) in records.iter().enumerate() {
        bytes[relocations + i * 10..relocations + (i + 1) * 10]
            .copy_from_slice(&BASE[relocations + record * 10..relocations + (record + 1) * 10]);
    }
    bytes
}
fn merge(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut objects = [CoffObject::parse("r.obj", bytes).unwrap()];
    let opts = PeArgs {
        manifest_embed: true,
        ..Default::default()
    };
    let result = build(
        &[],
        &mut objects,
        &opts,
        0x8664,
        (false, false),
        CacheRecorder::default(),
        &mut Vec::new(),
    );
    assert_eq!(objects[0].is_droppable_section(0), result.is_ok());
    result.map(Option::unwrap)
}
fn values(bytes: &[u8]) -> Vec<(u32, u64, u32)> {
    let object = CoffObject::parse("merged.obj", bytes).unwrap();
    let tree = object.section_data(&object.sections[0]);
    assert_eq!(word(tree, 16), 10);
    let names = word(tree, 20) & 0x7fff_ffff;
    (0..4)
        .map(|i| {
            let id = word(tree, names + 16 + i * 8) as u32;
            let languages = word(tree, names + 20 + i * 8) & 0x7fff_ffff;
            let leaf = word(tree, languages + 20);
            let data = word(tree, leaf);
            (
                id,
                u64::from_le_bytes(tree[data..data + 8].try_into().unwrap()),
                word(tree, leaf + 8) as u32,
            )
        })
        .collect()
}
fn expected(leaves: &[usize]) -> Vec<(u32, u64, u32)> {
    leaves
        .iter()
        .enumerate()
        .map(|(i, &leaf)| (i as u32 + 1, leaf as u64 + 1, leaf as u32 + 17))
        .collect()
}
fn permutations(prefix: Vec<usize>, out: &mut Vec<Vec<usize>>) {
    if prefix.len() == 4 {
        out.push(prefix);
        return;
    }
    for i in 0..4 {
        if !prefix.contains(&i) {
            let mut next = prefix.clone();
            next.push(i);
            permutations(next, out);
        }
    }
}
#[test]
fn every_four_leaf_and_relocation_permutation_preserves_payloads() {
    let mut orders = Vec::new();
    permutations(Vec::new(), &mut orders);
    for leaves in &orders {
        for records in &orders {
            assert_eq!(
                values(&merge(&changed(leaves, records)).unwrap()),
                expected(leaves)
            );
        }
    }
}
#[test]
fn aliased_leaves_and_duplicate_addresses_use_the_first_relocation() {
    for leaves in [[0, 0, 0, 0], [0, 1, 1, 3], [3, 0, 3, 0]] {
        assert_eq!(
            values(&merge(&changed(&leaves, &[0, 1, 2, 3])).unwrap()),
            expected(&leaves)
        );
    }
    let mut bytes = BASE.to_vec();
    let relocations = word(BASE, 44);
    let mut duplicate = BASE[relocations..relocations + 10].to_vec();
    put(&mut duplicate, 4, 1);
    bytes.splice(relocations + 10..relocations + 10, duplicate);
    put(&mut bytes, 8, word(BASE, 8) + 10);
    bytes[52..54].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(values(&merge(&bytes).unwrap()), expected(&[0, 1, 2, 3]));
    // A bad first entry must fail even when a later duplicate is usable.
    put(&mut bytes, relocations + 4, 99);
    let error = format!("{:#}", merge(&bytes).unwrap_err());
    assert!(
        error.contains("relocation symbol is outside the symbol table"),
        "{error}"
    );
}
#[test]
fn later_address_prefix_and_missing_or_truncated_fields_keep_errors() {
    let mut bytes = BASE.to_vec();
    let relocations = word(BASE, 44);
    let mut prefix = BASE[relocations..relocations + 10].to_vec();
    put(&mut prefix, 0, word(BASE, 36) - 1);
    bytes.splice(relocations..relocations, prefix);
    put(&mut bytes, 8, word(BASE, 8) + 10);
    bytes[52..54].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(values(&merge(&bytes).unwrap()), expected(&[0, 1, 2, 3]));
    for leaf in 0..4 {
        let mut missing = BASE.to_vec();
        put(&mut missing, relocations + leaf * 10, word(BASE, 36) - 1);
        let error = format!("{:#}", merge(&missing).unwrap_err());
        assert!(error.contains("a data entry has no relocation"), "{error}");
        let mut truncated = missing;
        let ptr = pointers(BASE)[leaf];
        put(&mut truncated, ptr, word(BASE, 36) - 2);
        let error = format!("{:#}", merge(&truncated).unwrap_err());
        assert!(error.contains("truncated data entry"), "{error}");
    }
}

#[test]
fn extended_relocation_count_skips_the_sentinel_and_unused_suffix() {
    let relocations = word(BASE, 44);
    let symbols = word(BASE, 8);
    let mut table = vec![0u8; 65536 * 10];
    put(&mut table, 0, 65536);
    table[10..50].copy_from_slice(&BASE[relocations..symbols]);
    for i in 5..65536 {
        table[i * 10..i * 10 + 10].copy_from_slice(&BASE[relocations..relocations + 10]);
    }
    let mut bytes = BASE[..relocations].to_vec();
    bytes.extend(table);
    bytes.extend_from_slice(&BASE[symbols..]);
    put(&mut bytes, 8, relocations + 65536 * 10);
    put(&mut bytes, 56, word(BASE, 56) | 0x0100_0000);
    bytes[52..54].copy_from_slice(&65535u16.to_le_bytes());
    assert_eq!(values(&merge(&bytes).unwrap()), expected(&[0, 1, 2, 3]));
}
