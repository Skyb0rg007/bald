//! Rebind complete ledger metadata; payload/name/scope checks are untimed.
use bald_pe_incr_pseudo_state::{Site, Table, View, aliases::Alias, record_with_aliases};
use std::{collections::BTreeMap, hint::black_box, time::Instant};
fn aliases(n: usize) -> Vec<Alias> {
    (0..n)
        .rev()
        .map(|i| Alias {
            source: 11 + i as u128,
            base: 11 + i as u128,
            import: 17,
            owned: i % 2 == 0,
            pinned: i % 3 == 0,
        })
        .collect()
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let width: usize = parts[1].parse().unwrap();
    let names: usize = parts[2].parse().unwrap();
    let mode = parts[3];
    let n: usize = args[2].parse().unwrap();
    let owners: BTreeMap<_, _> = (0..count)
        .map(|i| {
            (
                i as u32,
                (0..width)
                    .map(|j| Site {
                        import: 17,
                        source: 11,
                        section: (1u128 << 100) + i as u128,
                        offset: j as u32 * 8,
                        bits: if j % 2 == 0 { 32 } else { 64 },
                        rva: 0x10000 + (i * width + j) as u32 * 8,
                        ordinal: j as u32,
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    let old = aliases(if mode == "grow" { 0 } else { names });
    let next = aliases(if mode == "shrink" { 0 } else { names });
    let table = Table {
        output: 3,
        rva: 0x2000,
        used: (count * width) as u32,
        capacity: (count * width) as u32 + 4,
    };
    let bytes = record_with_aliases(table, [7, 9], 127, &owners, &old).unwrap();
    let bytes = View::parse(&bytes)
        .unwrap()
        .rebind_providers(&old, std::iter::once((17, b"__imp_fixture".as_slice())))
        .unwrap();
    let scopes =
        bald_pe_incr_pseudo_scopes::record(count.max(1) as u32, BTreeMap::from([(0, vec![11])]))
            .unwrap();
    let mut bytes = View::parse(&bytes).unwrap().rebind_scopes(&scopes).unwrap();
    if mode == "corrupt" {
        *bytes.last_mut().unwrap() ^= 1;
    }
    let view = View::parse(&bytes).unwrap();
    let expected = view.rebind(&next).unwrap();
    let decoded = View::parse(&expected).unwrap();
    assert_eq!(decoded.table, table);
    assert_eq!(decoded.bounds, [7, 9]);
    assert_eq!(decoded.owned, 127);
    assert_eq!(decoded.provider_name(17), Some(b"__imp_fixture".as_slice()));
    assert_eq!(decoded.scopes().unwrap().encoded(), scopes);
    let mut sorted = next.clone();
    sorted.sort_unstable_by_key(|a| a.source);
    assert_eq!(decoded.aliases().rows().collect::<Vec<_>>(), sorted);
    for (&owner, sites) in &owners {
        if mode == "corrupt" && owner as usize == count - 1 {
            assert!(decoded.sites(owner).is_none());
        } else {
            assert_eq!(decoded.sites(owner).as_ref(), Some(sites));
        }
    }
    let fingerprint = twox_hash::XxHash3_128::oneshot(&expected);
    let length = expected.len();
    let begin = Instant::now();
    for _ in 0..n {
        black_box(black_box(view).rebind(black_box(&next)));
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(view.rebind(&next).unwrap(), expected);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{n},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{length}}}"
    );
}
