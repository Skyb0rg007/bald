//! Document reachability independent of parser and library representation.
use std::ops::Range;

pub fn reachable(
    root: &str,
    count: usize,
    find: impl Fn(&str) -> Option<usize>,
    edges: &mut [String],
    ranges: &[Range<usize>],
    mut pending: Vec<String>,
) -> (Vec<usize>, Vec<String>) {
    let mut seen = vec![false; count];
    let mut kept = Vec::new();
    let mut external = Vec::new();
    let mut cursor = 0;
    while cursor < pending.len() {
        let name = &pending[cursor];
        if name != root {
            if let Some(index) = find(name) {
                if !std::mem::replace(&mut seen[index], true) {
                    kept.push(index);
                    if let Some(range) = ranges.get(index) {
                        pending.extend(edges[range.clone()].iter_mut().map(std::mem::take));
                    }
                }
            } else if !external.contains(name) {
                external.push(std::mem::take(&mut pending[cursor]));
            }
        }
        cursor += 1;
    }
    (kept, external)
}
