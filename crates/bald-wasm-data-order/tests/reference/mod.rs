// Frozen segment ordering from 27351f668 for differential validation.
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
    let mut order: Vec<u32> = (0..segments.len() as u32).collect();
    order.sort_by_key(|&id| segments[id as usize].0);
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
