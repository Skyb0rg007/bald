//! Public address-run placement, including real retained-plan hits and misses.
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_layout_sequence::place;
use bald_relink_reuse::{Key, Session};
use std::{hint::black_box, path::Path, sync::Arc, time::Instant};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "address-bench",
    )
    .unwrap()
}
fn legacy_key(domain: &[u8], start: u64, shape: &[(u64, u64)]) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"layout-sequence-v1");
    key.bytes(domain);
    key.word(start);
    key.word(shape.len() as u64);
    for &(a, s) in shape {
        key.word(a);
        key.word(s);
    }
    key.finish()
}
fn reference(start: u64, shape: &[(u64, u64)]) -> Result<(u64, Vec<u64>), String> {
    let mut end = u128::from(start);
    let mut addresses = Vec::new();
    for &(alignment, size) in shape {
        if alignment == 0 {
            return Err("layout alignment must be nonzero".into());
        }
        end = end.div_ceil(u128::from(alignment)) * u128::from(alignment);
        let at = u64::try_from(end).map_err(|_| "address layout alignment overflow")?;
        addresses.push(at);
        end += u128::from(size);
        u64::try_from(end).map_err(|_| "address layout size overflow")?;
    }
    Ok((end as u64, addresses))
}
fn identity(result: &(u64, Vec<u64>)) -> u64 {
    std::iter::once(result.0)
        .chain(result.1.iter().copied())
        .fold(0, |h: u64, n| h.wrapping_mul(31).wrapping_add(n))
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let shape: Vec<_> = (0..count)
        .map(|i| match parts[1] {
            "odd" => (1 + (i % 31) as u64, 3 + (i % 65) as u64),
            "zero" => (1 << (i % 12), 0),
            "align0" if i == count / 2 => (0, 1),
            "overflow" if i == count / 2 => (1, u64::MAX),
            _ => (1 << (i % 12), (i % 65) as u64),
        })
        .collect();
    let domain: Vec<_> = if parts[2] == "long" {
        b"domain/\0\xff".repeat(128)
    } else {
        b"pe-virtual".to_vec()
    };
    let start = 3;
    let expected = reference(start, &shape);
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    let cold = session(&path);
    if matches!(parts[3], "hit" | "bad") {
        let bytes: Vec<_> = if parts[3] == "hit" {
            let (end, addresses) = expected.as_ref().unwrap();
            std::iter::once(*end)
                .chain(addresses.iter().copied())
                .flat_map(u64::to_le_bytes)
                .collect()
        } else {
            vec![0; (count + 1) * 8 + 1]
        };
        cold.record(legacy_key(&domain, start, &shape), &bytes);
        cold.save();
    }
    let warm = session(&path);
    assert_eq!(warm.warm, matches!(parts[3], "hit" | "bad"));
    let reuse = match parts[3] {
        "none" => None,
        "miss" => Some(cold.as_ref()),
        _ => Some(warm.as_ref()),
    };
    let result = place(reuse, &domain, start, &shape).map_err(|e| e.to_string());
    assert_eq!(result, expected);
    let (hash, length) = match &result {
        Ok(result) => (identity(result), result.1.len()),
        Err(e) => (
            e.bytes()
                .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b))),
            0,
        ),
    };
    let begin = Instant::now();
    for _ in 0..iterations {
        let _ = black_box(place(
            black_box(reuse),
            black_box(&domain),
            black_box(start),
            black_box(&shape),
        ));
    }
    let ns = begin.elapsed().as_nanos();
    // Verify the recorded key and payload outside the timer as well.
    if let Ok((end, addresses)) = result
        && let Some(reuse) = reuse
    {
        let recorded = reuse.recorded(legacy_key(&domain, start, &shape)).unwrap();
        let expected: Vec<_> = std::iter::once(end)
            .chain(addresses)
            .flat_map(u64::to_le_bytes)
            .collect();
        assert_eq!(recorded.as_ref(), expected);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{hash},\"length\":{length}}}"
    );
}
