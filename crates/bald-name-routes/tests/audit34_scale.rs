//! Round-34 audit (SCALE): `--wrap` name routes at scale.

use bald_name_routes::Routes;
use std::time::{Duration, Instant};

/// Severity: quadratic slowdown (link time). Fixed.
/// Rule: GNU ld 2.42 and LLD 23 look `--wrap` names up in hash tables, so a
/// link with N `--wrap` options costs O(N): 20,000 `--wrap=fN` over an
/// object defining `fN`, `__wrap_fN` and calling `__real_fN` links in
/// 0.07 s (GNU ld) and 0.06 s (LLD).
/// Repro: the same link took bald 0.84 s / 3.6 s / 10 s (GNU mode) and
/// 1.1 s / 4.5 s / 16.7 s (ld.lld mode) for 5,000 / 10,000 / 20,000 wraps:
/// `bald-resolve-shards` `resolve_phase1` and `bald-resolve-wrap-metadata`
/// `real_references` test every global against the wrapped spellings with
/// `Routes::sampled` / `Routes::find`, which scanned every row.
/// Offender: `crates/bald-name-routes/src/lib.rs` `Routes::{sampled, find}`
/// (linear `rows.iter()`, "a handful of exact names").
#[test]
fn many_routes_are_looked_up_without_scanning_them_all() {
    const COUNT: usize = 40_000;
    let names: Vec<Vec<u8>> = (0..COUNT).map(|i| format!("__real_f{i}").into_bytes()).collect();
    let routes = Routes::new(names.iter().enumerate().map(|(i, name)| (name.as_slice(), i)));
    let start = Instant::now();
    for (i, name) in names.iter().enumerate() {
        let route = bald_input_name::name_bytes_hash(name);
        assert!(routes.sampled(name.len() as u32, route));
        assert_eq!(routes.find(name.len() as u32, route, || name.as_slice()), Some(i));
        let other = format!("__real_g{i}").into_bytes();
        let other_route = bald_input_name::name_bytes_hash(&other);
        assert_eq!(routes.find(other.len() as u32, other_route, || other.as_slice()), None);
    }
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(2), "{COUNT} lookups among {COUNT} routes took {elapsed:?}");
}

/// Duplicate names keep the first value, as the linear scan did.
#[test]
fn duplicate_names_keep_the_first_value() {
    let routes = Routes::new([(b"a".as_slice(), 1), (b"bb".as_slice(), 2), (b"a".as_slice(), 3)]);
    assert_eq!(routes.find(1, bald_input_name::name_bytes_hash(b"a"), || b"a"), Some(1));
    assert_eq!(routes.find(2, bald_input_name::name_bytes_hash(b"bb"), || b"bb"), Some(2));
}
