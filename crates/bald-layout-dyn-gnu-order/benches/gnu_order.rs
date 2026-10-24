//! Time the full order operation; cloning fixtures and validation are untimed.
use bald_elf_hash::GnuHashShape;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_gnu_order::{DynsymTables, order};
use bald_layout_types::{DynStringOffset, DynamicSymbolHash, DynsymMap};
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
}

fn run(base: &Tables, strings: &[u8]) -> (Duration, Tables) {
    let mut data = base.clone();
    let start = Instant::now();
    order(
        DynsymTables {
            dynstr: black_box(strings),
            dynsyms: &mut data.ids,
            name_offsets: &mut data.offsets,
            hashes: &mut data.hashes,
            map: &mut data.map,
            aliases: &mut [],
            versym: &mut data.versions,
            symoffset: DynamicSymbolId::from_u32(1),
        },
        true,
        false,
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
    let iterations: usize = args.get(2).map(|v| v.parse().unwrap()).unwrap_or(100);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let mut strings = vec![0];
        let mut offsets = Vec::new();
        let mut hashes = Vec::new();
        for i in 0..count {
            let name = format!("export_{i:08x}_entry");
            offsets.push(DynStringOffset::from_usize_unchecked(strings.len()));
            strings.extend_from_slice(name.as_bytes()); strings.push(0);
            let hash = name.bytes().fold(5381u32, |h,b| h.wrapping_mul(33).wrapping_add(u32::from(b)));
            hashes.push(DynamicSymbolHash::from((0, hash)));
        }
        let ids: Vec<_> = (0..count).map(GlobalId::from_usize_unchecked).collect();
        let mut map = DynsymMap::default();
        if count >= 4096 { map.make_dense(count); }
        for (i,&id) in ids.iter().enumerate() { map.insert(id, DynamicSymbolId::from_usize_unchecked(i + 1)); }
        let versions: Vec<_> = std::iter::once(0).chain((0..count).map(|i| (i % 32767 + 1) as u16)).collect();
        let base = Tables { ids, offsets, hashes: if parts[1] == "cached" { hashes.clone() } else { Vec::new() }, map, versions };
        let shape = GnuHashShape::new(count as u32, 32);
        let mut expected: Vec<_> = (0..count).collect();
        expected.sort_by_key(|&i| hashes[i].gnu % shape.nbucket);
        let (_, actual) = run(&base, &strings);
        let mut fingerprint = 0u64;
        for (i,&old) in expected.iter().enumerate() {
            assert_eq!(actual.ids[i], base.ids[old]);
            assert_eq!(actual.offsets[i], base.offsets[old]);
            assert_eq!(actual.versions[i + 1], base.versions[old + 1]);
            assert_eq!(actual.map.get(actual.ids[i]), Some(DynamicSymbolId::from_usize_unchecked(i + 1)));
            if !actual.hashes.is_empty() { assert_eq!(actual.hashes[i].gnu, hashes[old].gnu); }
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(old as u64);
        }
        let mut elapsed = Duration::ZERO;
        for _ in 0..iterations {
            let (time, result) = run(black_box(&base), black_box(&strings));
            elapsed += time;
            black_box(result);
        }
        println!("{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"symbols\":{count},\"buckets\":{},\"fingerprint\":{fingerprint}}}",elapsed.as_nanos(),shape.nbucket);
    });
}
