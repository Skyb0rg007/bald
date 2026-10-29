//! Mixed comparators require GNU's repeated per-pattern tree insertions.
//! Reference: https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_42/ld/ldlang.c
use bald_input_origin::Source;
use bald_script_sections::InputSpec;
use bald_script_sort_kind::SortKind;
use std::cmp::Ordering;
const NONE: usize = usize::MAX;
struct Node {
    item: usize,
    left: usize,
    right: usize,
}

/// Return each input's first in-order occurrence. The caller retains its
/// ordinary fast sorts when all patterns use the same comparator.
pub fn order<'a>(
    spec: &InputSpec,
    len: usize,
    sorted_files: bool,
    descriptor: impl Fn(usize) -> (Source<'a>, &'a [u8]),
    compare: impl Fn(SortKind, usize, usize) -> Ordering,
) -> Vec<usize> {
    // ldlang.c's prefix tree registers the statement for every pattern.
    // Each visited registration calls the whole statement's matching loop.
    let prefixes: Vec<_> = spec
        .sections
        .iter()
        .map(|pattern| {
            if let Some(exact) = pattern.exact_name() {
                return (exact.to_vec(), true);
            }
            let expression = pattern.expression_bytes();
            let mut prefix = Vec::new();
            let mut at = 0;
            while at < expression.len() && !matches!(expression[at], b'*' | b'?' | b'[') {
                let byte = expression[at];
                at += 1;
                if byte == b'\\' && expression.get(at) == Some(&b'\\') {
                    at += 1;
                }
                prefix.push(byte);
            }
            (prefix, false)
        })
        .collect();
    let mut nodes: Vec<Node> = Vec::new();
    let mut root = NONE;
    let mut rightmost = NONE;
    for item in 0..len {
        let (source, name) = descriptor(item);
        let visits = prefixes
            .iter()
            .filter(|(prefix, exact)| {
                if *exact {
                    name == prefix
                } else {
                    name.starts_with(prefix)
                }
            })
            .count();
        for _ in 0..visits {
            for (index, pattern) in spec.sections.iter().enumerate() {
                if !pattern.matches(name)
                    || spec
                        .file
                        .scopes()
                        .is_some_and(|scope| !scope.section_matches(index, source))
                {
                    continue;
                }
                let kind = spec
                    .pattern_sorts
                    .get(index)
                    .map_or(spec.sort, |&(kind, _)| kind);
                let id = nodes.len();
                nodes.push(Node {
                    item,
                    left: NONE,
                    right: NONE,
                });
                if root == NONE {
                    root = id;
                    rightmost = id;
                    continue;
                }
                let mut parent = if kind == SortKind::None && !sorted_files {
                    rightmost
                } else {
                    root
                };
                loop {
                    let left = (kind != SortKind::None || sorted_files)
                        && compare(kind, item, nodes[parent].item).is_lt();
                    let slot = if left {
                        &mut nodes[parent].left
                    } else {
                        &mut nodes[parent].right
                    };
                    if *slot == NONE {
                        *slot = id;
                        if !left && parent == rightmost {
                            rightmost = id;
                        }
                        break;
                    }
                    parent = *slot;
                }
            }
        }
    }
    let mut result = Vec::with_capacity(len);
    let mut seen = vec![false; len];
    let mut stack = Vec::new();
    let mut node = root;
    while node != NONE || !stack.is_empty() {
        while node != NONE {
            stack.push(node);
            node = nodes[node].left;
        }
        let top = stack.pop().unwrap();
        let item = nodes[top].item;
        if !seen[item] {
            seen[item] = true;
            result.push(item);
        }
        node = nodes[top].right;
    }
    result.extend((0..len).filter(|&item| !seen[item]));
    result
}
