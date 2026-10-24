mod fixture;
mod reference;

use bald_input_storage::LinkStorage;
use bald_layout_dyn_loader::loaded_closure;
use fixture::{Fixture, Header};
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64-chain");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let fixture = if let Some(index) = case.strip_prefix("native-") {
        let root = std::env::var("BALD_LOADER_REPLAYS").expect("set replay directory");
        Fixture::replay(&std::fs::read(format!("{root}/{index}.bin")).unwrap())
    } else {
        let (count, shape) = case.split_once('-').unwrap();
        Fixture::synthetic(count.parse().unwrap(), shape)
    };
    let header = Header::new();
    let storage = LinkStorage::new_one_shot();
    let dsos = fixture.dsos(&storage, &header.0);
    let run = || {
        loaded_closure(
            black_box(&dsos),
            black_box(&fixture.retained),
            black_box(&fixture.identities),
        )
    };
    let expected = reference::loaded_closure(&dsos, &fixture.retained, &fixture.identities);
    if let Some(captured) = &fixture.expected {
        assert_eq!(&expected, captured);
    }
    let result = run();
    assert_eq!(result, expected);
    let fingerprint = result.iter().fold(0u64, |h, id| {
        h.wrapping_mul(31).wrapping_add(id.index() as u64)
    });
    let references: usize = dsos.iter().map(|dso| dso.refs.len()).sum();
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"dsos\":{},\"references\":{references},\"retained\":{},\"loaded\":{},\"capacity\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        dsos.len(),
        fixture.retained.len(),
        result.len(),
        result.capacity()
    );
}
