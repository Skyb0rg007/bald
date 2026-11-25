use bald_wasm_data_order::data_order::{by_output_segment, rank};

type Ref = (usize, usize);

/// wasm-ld's layout, naively: an output segment per distinct key in order of
/// first appearance, segments stably sorted by rank, chunks in input order.
fn model<'a>(data: &[Ref], segment: impl Fn(Ref) -> (&'a str, bool)) -> (Vec<Ref>, Vec<usize>) {
    let mut segments: Vec<((&str, bool), Vec<Ref>)> = Vec::new();
    for &r in data {
        let key = segment(r);
        match segments.iter_mut().find(|(k, _)| *k == key) {
            Some((_, members)) => members.push(r),
            None => segments.push((key, vec![r])),
        }
    }
    segments.sort_by_key(|((name, _), _)| rank(name));
    let mut starts = vec![0];
    for (_, members) in &segments {
        starts.push(starts.last().unwrap() + members.len());
    }
    (segments.into_iter().flat_map(|(_, members)| members).collect(), starts)
}

#[test]
fn rank_buckets_keep_first_appearance_and_input_order_for_names_and_tls_keys() {
    let mut state = 0x0078_324a_bc91_u64;
    let prefixes = [".rodata.", ".data.", "custom.", ".tdata.", ".bss."];
    for count in [0, 1, 32, 257, 4096] {
        for seed in 0..128 {
            let keys = (seed * 17 % 1024 + 1).min(count.max(1));
            let names: Vec<_> = (0..keys).map(|i| format!("{}{i}", prefixes[(i * 7 + seed) % 5])).collect();
            let ids: Vec<_> = (0..count)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as usize % keys
                })
                .collect();
            let key = |r: (usize, usize)| (names[ids[r.1]].as_str(), r.1.is_multiple_of(3));
            let mut actual: Vec<_> = (0..count).map(|i| (0, i)).collect();
            let (expected, expected_starts) = model(&actual, key);
            let starts = by_output_segment(&mut actual, key);
            assert_eq!(starts, expected_starts, "count={count} seed={seed}");
            assert_eq!(actual, expected, "count={count} seed={seed}");
        }
    }
}

#[test]
fn uniform_and_prefix_paths_preserve_callback_order_and_tls_identity() {
    use std::cell::RefCell;
    for count in [0, 1, 2, 8, 257, 4096] {
        for shape in ["uniform", "early", "late", "tls", "tailfirst"] {
            let names: Vec<String> = (0..count)
                .map(|i| {
                    if shape == "tailfirst" && i + 1 == count {
                        ".rodata.first".into()
                    } else if shape == "tailfirst" {
                        ".bss.last".into()
                    } else if shape == "early" && i > 0 || shape == "late" && i + 1 == count {
                        ".data.other".into()
                    } else {
                        ".data.same".into()
                    }
                })
                .collect();
            let input: Vec<_> = (0..count).map(|i| (0, i)).collect();
            let calls = RefCell::new(Vec::new());
            let key = |r: (usize, usize)| {
                calls.borrow_mut().push(r);
                (names[r.1].as_str(), shape == "tls" && r.1 + 1 == count)
            };
            let mut actual = input.clone();
            let starts = by_output_segment(&mut actual, key);
            assert_eq!(*calls.borrow(), input, "count={count} shape={shape}");
            let (expected, expected_starts) =
                model(&input, |r| (names[r.1].as_str(), shape == "tls" && r.1 + 1 == count));
            assert_eq!(actual, expected, "count={count} shape={shape}");
            assert_eq!(starts, expected_starts, "count={count} shape={shape}");
        }
    }
}
