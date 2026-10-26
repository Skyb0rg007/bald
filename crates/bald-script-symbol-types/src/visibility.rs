//! GNU visibility constraints survive reassignment independently of symbol type.
use super::TypeSource;
use bald_resolve_types::merge_visibility;
use bald_script_expr::Expr;
use rustc_hash::FxHashMap;

/// Propagate along source aliases and all assignments of the same name.
/// Called only for reassigned GNU symbols with nondefault visibility. A flat
/// reverse-edge list avoids one allocation per alias; each visibility can
/// strengthen at most three times, including through forward edges and cycles.
pub(super) fn inherit<'a>(
    assigned: &[(&'a [u8], &Expr)],
    sources: &[TypeSource],
    previous: &mut FxHashMap<&'a [u8], usize>,
) -> Vec<u8> {
    let mut visibility = Vec::with_capacity(sources.len());
    let mut heads = vec![usize::MAX; sources.len()];
    let mut edges = Vec::with_capacity(3 * sources.len());
    previous.clear();
    {
        let mut edge = |source: usize, target| {
            edges.push((target, heads[source]));
            heads[source] = edges.len() - 1;
        };
        for (index, (&(name, _), source)) in assigned.iter().zip(sources).enumerate() {
            let value = match *source {
                TypeSource::Value((_, visibility)) => visibility,
                TypeSource::Assignment(target, visibility) => {
                    edge(target, index);
                    visibility
                }
                TypeSource::Visiting => unreachable!("sources have not been visited"),
            };
            visibility.push(value);
            if let Some(prior) = previous.insert(name, index) {
                edge(prior, index);
                // Visibility is a constraint on the name, including aliases
                // that copied an earlier assignment's type and value.
                edge(index, prior);
            }
        }
    }
    let mut pending: Vec<_> = visibility
        .iter()
        .enumerate()
        .filter_map(|(index, &value)| (value != 0).then_some(index))
        .collect();
    while let Some(source) = pending.pop() {
        let mut edge = heads[source];
        while edge != usize::MAX {
            let (target, next) = edges[edge];
            let value = merge_visibility(visibility[target], visibility[source]);
            if value != visibility[target] {
                visibility[target] = value;
                pending.push(target);
            }
            edge = next;
        }
    }
    visibility
}
