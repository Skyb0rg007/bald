//! Complete public ordering; fixture cloning and the stable oracle are untimed.
use bald_elf_hash::{GnuHashShape, elf_hash_cstr, gnu_hash_cstr};
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_gnu_order::{DynsymTables, order};
use bald_layout_types::{
    CopyAlias, CopyRelocationId, DynStringOffset, DynamicSymbolHash, DynsymMap,
};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Tables {
    ids: Vec<GlobalId>,
    offsets: Vec<DynStringOffset>,
    hashes: Vec<DynamicSymbolHash>,
    map: DynsymMap,
    versions: Vec<u16>,
    aliases: Vec<CopyAlias>,
}

fn run(base: &Tables, strings: &[u8], prefix: usize, gnu: bool) -> (Duration, Tables) {
    let mut data = base.clone();
    let start = Instant::now();
    order(
        DynsymTables {
            dynstr: black_box(strings),
            dynsyms: &mut data.ids,
            name_offsets: &mut data.offsets,
            hashes: &mut data.hashes,
            map: &mut data.map,
            aliases: &mut data.aliases,
            versym: &mut data.versions,
            symoffset: DynamicSymbolId::from_usize_unchecked(prefix + 1),
        },
        gnu,
        true,
    );
    let elapsed = start.elapsed();
    black_box(&data);
    (elapsed, data)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-uncached-256");
    let parts: Vec<_> = case.split('-').collect();
    let threads: usize = parts[0].parse().unwrap();
    let count: usize = parts[2].parse().unwrap();
    let shape = parts.get(3).copied().unwrap_or("plain");
    let capture = args.iter().any(|v| v == "--capture");
    let iterations: usize = args.get(2).map(|v| v.parse().unwrap()).unwrap_or(100);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let prefix = if shape == "prefix" || shape == "mixed" { count / 2 + 3 } else { 0 };
        let aliases_count = if shape == "aliases" || shape == "mixed" { count.min(3) } else { 0 };
        let globals = prefix + count - aliases_count;
        let mut strings = vec![0];
        let mut offsets = Vec::new();
        let mut hashes = Vec::new();
        for i in 0..prefix + count {
            let name = format!("export_{i:08x}_entry");
            offsets.push(DynStringOffset::from_usize_unchecked(strings.len()));
            strings.extend_from_slice(name.as_bytes()); strings.push(0);
            let tail = &strings[offsets[i].index()..];
            hashes.push(DynamicSymbolHash::from((elf_hash_cstr(tail), gnu_hash_cstr(tail))));
        }
        let ids: Vec<_> = (0..globals).map(GlobalId::from_usize_unchecked).collect();
        let mut map = DynsymMap::default();
        if globals >= 4096 { map.make_dense(globals); }
        for (i,&id) in ids.iter().enumerate() { map.insert(id, DynamicSymbolId::from_usize_unchecked(i + 1)); }
        let aliases: Vec<_> = (0..aliases_count).map(|i| CopyAlias {
            name: offsets[globals + i], copy: CopyRelocationId::from_usize_unchecked(i),
            index: DynamicSymbolId::from_u32(0), sym_type: 1, weak: i % 2 == 0,
            copy_record: i % 2 == 1, size: 4 + i as u64,
        }).collect();
        let versions: Vec<_> = std::iter::once(0).chain((0..prefix + count).map(|i| (i % 32767 + 1) as u16)).collect();
        let shape_hash = GnuHashShape::new(count as u32, 32);
        if shape == "ordered" {
            let mut indices: Vec<_> = (0..count).collect();
            indices.sort_by_key(|&i| hashes[i].gnu % shape_hash.nbucket);
            offsets = indices.iter().map(|&i| offsets[i]).collect();
            hashes = indices.iter().map(|&i| hashes[i]).collect();
        }
        let gnu = shape != "disabled";
        let base = Tables { ids, offsets: offsets[..globals].to_vec(),
            hashes: if parts[1] == "cached" || shape == "ordered" { hashes.clone() } else { Vec::new() },
            map, versions, aliases };
        let mut expected: Vec<_> = (0..count).collect();
        let sorts = gnu && shape_hash.nbucket > 1;
        if sorts { expected.sort_by_key(|&i| hashes[prefix + i].gnu % shape_hash.nbucket); }
        let (_, actual) = run(&base, &strings, prefix, gnu);
        assert_eq!(&actual.ids[..prefix], &base.ids[..prefix]);
        assert_eq!(&actual.offsets[..prefix], &base.offsets[..prefix]);
        assert_eq!(&actual.versions[..prefix + 1], &base.versions[..prefix + 1]);
        let mut global = prefix;
        let mut alias = 0;
        let mut fingerprint = 0u64;
        for (rank, &old) in expected.iter().enumerate() {
            let index = DynamicSymbolId::from_usize_unchecked(prefix + rank + 1);
            if old < globals - prefix {
                assert_eq!(actual.ids[global], base.ids[prefix + old]);
                assert_eq!(actual.offsets[global], base.offsets[prefix + old]);
                assert_eq!(actual.map.get(actual.ids[global]), Some(index));
                global += 1;
            } else {
                let mut wanted = base.aliases[old - (globals - prefix)];
                wanted.index = index;
                assert_eq!(actual.aliases[alias], wanted);
                alias += 1;
            }
            assert_eq!(actual.versions[prefix + rank + 1], base.versions[prefix + old + 1]);
            if !actual.hashes.is_empty() {
                assert_eq!(actual.hashes[prefix + rank].gnu, hashes[prefix + old].gnu);
                assert_eq!(actual.hashes[prefix + rank].elf, hashes[prefix + old].elf);
            }
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(old as u64);
        }
        if capture {
            let mappings: Vec<_> = base.ids.iter().map(|&id| actual.map.get(id)).collect();
            println!("{:?}|{:?}|{:?}|{:?}|{:?}|{:?}", actual.ids, actual.offsets,
                actual.hashes, actual.versions, actual.aliases, mappings);
            return;
        }
        let mut elapsed = Duration::ZERO;
        for _ in 0..iterations {
            let (time, result) = run(black_box(&base), black_box(&strings), prefix, gnu);
            elapsed += time;
            black_box(result);
        }
        println!("{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"symbols\":{count},\"buckets\":{},\"fingerprint\":{fingerprint}}}", elapsed.as_nanos(), shape_hash.nbucket);
    });
}
