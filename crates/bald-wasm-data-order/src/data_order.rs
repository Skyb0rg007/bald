//! Order live data as current wasm-ld lays out its output segments.

use bald_wasm_binary::Ref;
use hashbrown::HashMap;

/// The rank wasm-ld gives an output segment by name: read-only data, then
/// data, then other names, TLS and BSS.
pub fn rank(name: &str) -> u8 {
    if name.starts_with(".rodata") {
        0
    } else if name.starts_with(".data") {
        1
    } else if name.starts_with(".tdata") {
        3
    } else if name.starts_with(".bss") {
        4
    } else {
        2
    }
}

/// Reorder `data`, given in input order, into output segments keyed by
/// `segment`. As in wasm-ld, a segment is created where its first chunk
/// appears, segments are stably sorted by [`rank`] and chunks keep input
/// order within their segment. Returns the start of each segment in `data`,
/// followed by `data.len()`.
pub fn by_output_segment<'a>(
    data: &mut [Ref],
    segment: impl Fn(Ref) -> (&'a str, bool),
) -> Vec<usize> {
    let mut ids = HashMap::<_, u32>::new();
    let mut segments: Vec<(u8, usize)> = Vec::new();
    let members: Vec<u32> = data
        .iter()
        .map(|&r| {
            let key = segment(r);
            let id = *ids.entry(key).or_insert_with(|| {
                segments.push((rank(key.0), 0));
                segments.len() as u32 - 1
            });
            segments[id as usize].1 += 1;
            id
        })
        .collect();
    let order = if segments.len() <= 32 {
        let mut order: Vec<u32> = (0..segments.len() as u32).collect();
        order.sort_by_key(|&id| segments[id as usize].0);
        order
    } else {
        rank_order(&segments)
    };
    let mut starts = Vec::with_capacity(order.len() + 1);
    let mut next = vec![0; segments.len()];
    let mut end = 0;
    for &id in &order {
        starts.push(end);
        next[id as usize] = end;
        end += segments[id as usize].1;
    }
    starts.push(end);
    // Chunks are already in place when the ranks do not move a segment and
    // each segment's chunks are contiguous.
    let in_place = members.iter().enumerate().all(|(index, &id)| {
        let at = next[id as usize] == index;
        next[id as usize] += 1;
        at
    });
    if !in_place {
        for (&id, &start) in order.iter().zip(&starts) {
            next[id as usize] = start;
        }
        let source = data.to_vec();
        for (r, id) in source.into_iter().zip(members) {
            data[next[id as usize]] = r;
            next[id as usize] += 1;
        }
    }
    starts
}

#[inline(never)]
fn rank_order(segments: &[(u8, usize)]) -> Vec<u32> {
    let mut order: Vec<u32> = (0..segments.len() as u32).collect();
    debug_assert!(segments.len() > 32);
    if !segments.is_sorted_by_key(|&(rank, _)| rank) {
        // Only five ranks exist. Stable counting order keeps encounter order
        // within each rank without comparison sorting or sort scratch storage.
        let mut counts = [0usize; 5];
        for &(rank, _) in segments {
            counts[usize::from(rank)] += 1;
        }
        let mut next_by_rank = [0; 5];
        let mut total = 0;
        for (rank, count) in counts.into_iter().enumerate() {
            next_by_rank[rank] = total;
            total += count;
        }
        for (id, &(rank, _)) in segments.iter().enumerate() {
            let next = &mut next_by_rank[usize::from(rank)];
            order[*next] = id as u32;
            *next += 1;
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(names: &[(&'static str, bool)]) -> (Vec<Ref>, Vec<usize>) {
        let mut data: Vec<_> = (0..names.len()).map(|i| (i / 3, i % 3)).collect();
        let starts = by_output_segment(&mut data, |r| names[r.0 * 3 + r.1]);
        (data, starts)
    }

    #[test]
    #[ignore = "component performance measurement"]
    fn benchmark_rank_order() {
        use std::{hint::black_box, time::Instant};
        for (count, iterations) in [(33, 2000), (256, 500), (16384, 20), (65536, 5)] {
            for shape in ["interleaved", "ranked", "reverse", "uniform"] {
                let segments: Vec<_> = (0..count)
                    .map(|i| {
                        let rank = match shape {
                            "ranked" => i * 5 / count,
                            "reverse" => 4 - i * 5 / count,
                            "uniform" => 1,
                            _ => i * 3 % 5,
                        };
                        (rank as u8, 1)
                    })
                    .collect();
                let mut expected: Vec<_> = (0..count as u32).collect();
                expected.sort_by_key(|&id| segments[id as usize].0);
                assert_eq!(rank_order(&segments), expected);
                let fingerprint = expected
                    .iter()
                    .fold(0u64, |h, &id| h.wrapping_mul(31).wrapping_add(id.into()));
                let start = Instant::now();
                for _ in 0..iterations {
                    black_box(rank_order(black_box(&segments)));
                }
                let ns = start.elapsed().as_nanos();
                println!(
                    "BENCH {{\"case\":\"{count}-{shape}\",\"iterations\":{iterations},\"ns\":{ns},\"segments\":{count},\"fingerprint\":{fingerprint}}}"
                );
            }
        }
    }

    #[test]
    fn segments_follow_first_appearance_within_ranks() {
        let names = [
            (".bss", false),
            (".tdata", true),
            ("items", false),
            (".data", false),
            (".rodata", false),
            (".bss", false),
            (".data", false),
            (".tdata", true),
            ("other", false),
            (".rodata", false),
            ("items", false),
            (".rodata.special", false),
        ];
        let (data, starts) = order(&names);
        let flat: Vec<_> = data.iter().map(|r| r.0 * 3 + r.1).collect();
        assert_eq!(flat, [4, 9, 11, 3, 6, 2, 10, 8, 1, 7, 0, 5]);
        assert_eq!(starts, [0, 2, 3, 5, 7, 8, 10, 12]);
    }

    #[test]
    fn tls_flag_separates_equal_names_and_ordered_input_stays() {
        let names = [
            (".rodata", false),
            (".data", false),
            (".tdata", false),
            (".tdata", true),
            (".tdata", true),
        ];
        let (data, starts) = order(&names);
        assert_eq!(data, [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1)]);
        assert_eq!(starts, [0, 1, 2, 3, 5]);
        assert_eq!(order(&[]).1, [0]);
    }
}
