//! A cache hint changes startup ownership, never the requested execution width.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_env::CacheMode;
use bald_pool::build_for_cached_link;
use std::path::Path;

fn check(
    mode: CacheMode,
    output: &Path,
    bytes: Option<u64>,
    lanes: usize,
    one_shot: bool,
    caller: bool,
) {
    let output = output.to_owned();
    std::thread::spawn(move || {
        let pool = build_for_cached_link(
            rayon::ThreadPoolBuilder::new().num_threads(lanes),
            one_shot,
            bytes,
            &mode,
            &output,
        )
        .unwrap();
        assert_eq!(pool.current_num_threads(), lanes);
        assert_eq!(rayon::current_thread_index(), caller.then_some(0));
        let indices = pool.broadcast(|context| context.index());
        assert_eq!(indices, (0..lanes).collect::<Vec<_>>());
        assert_eq!(pool.install(|| rayon::join(|| 19, || 23)), (19, 23));
    })
    .join()
    .unwrap();
}

#[test]
fn only_present_moderate_four_lane_one_shot_caches_recruit_the_caller() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("out");
    let cache = temp.path().join("cache");
    let run =
        |mode, bytes, lanes, one_shot, caller| check(mode, &output, bytes, lanes, one_shot, caller);
    run(
        CacheMode::Path(cache.clone()),
        Some(8 << 20),
        4,
        true,
        false,
    );
    std::fs::create_dir(&cache).unwrap();
    run(
        CacheMode::Path(cache.clone()),
        Some(8 << 20),
        4,
        true,
        false,
    );
    std::fs::remove_dir(&cache).unwrap();
    // Even invalid contents only hint at startup: no cache is opened or trusted here.
    std::fs::write(&cache, b"corrupt cache").unwrap();
    for bytes in [
        Some(4 << 20),
        Some((4 << 20) + 1),
        Some(8 << 20),
        Some(32 << 20),
    ] {
        run(CacheMode::Path(cache.clone()), bytes, 4, true, true);
    }
    for (bytes, lanes, one_shot) in [
        (None, 4, true),
        (Some((32 << 20) + 1), 4, true),
        (Some(8 << 20), 8, true),
        (Some(8 << 20), 4, false),
    ] {
        run(
            CacheMode::Path(cache.clone()),
            bytes,
            lanes,
            one_shot,
            false,
        );
    }
    run(CacheMode::Disabled, Some(8 << 20), 4, true, false);
    run(CacheMode::Default, Some(8 << 20), 4, true, false);
    std::fs::write(temp.path().join("out.bald-cache"), b"corrupt cache").unwrap();
    run(CacheMode::Default, Some(8 << 20), 4, true, true);
}

#[test]
fn cached_pool_preserves_an_existing_rayon_caller() {
    let temp = tempfile::tempdir().unwrap();
    let cache = temp.path().join("cache");
    std::fs::write(&cache, b"cache hint").unwrap();
    let outer = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    outer.install(|| {
        let caller = std::thread::current().id();
        let pool = build_for_cached_link(
            rayon::ThreadPoolBuilder::new().num_threads(4),
            true,
            Some(8 << 20),
            &CacheMode::Path(cache),
            &temp.path().join("out"),
        )
        .unwrap();
        assert_eq!(pool.current_num_threads(), 4);
        assert_ne!(pool.install(|| std::thread::current().id()), caller);
        assert_eq!(rayon::current_thread_index(), Some(0));
    });
}
