//! Strongly connected components of a directed graph, in dependency order.

/// Tarjan's algorithm, iterative so long chains cannot exhaust the call
/// stack. `order` is a node's visit number, `low` the smallest visit number
/// it reaches within the component still being formed.
struct Tarjan {
    order: Vec<u32>,
    low: Vec<u32>,
    open: Vec<bool>,
    looped: Vec<bool>,
    pending: Vec<usize>,
    calls: Vec<(usize, usize)>,
    next: u32,
}
impl Tarjan {
    const UNSEEN: u32 = u32::MAX;
    fn visit(&mut self, node: usize) {
        self.order[node] = self.next;
        self.low[node] = self.next;
        self.next += 1;
        self.open[node] = true;
        self.pending.push(node);
        self.calls.push((node, 0));
    }
}

/// Pass each strongly connected component of the nodes not yet `done` to
/// `emit`, after every component it has an edge to, with whether it is a
/// cycle (more than one node, or one with an edge to itself). A component's
/// nodes are in ascending order. Without cycles this is DFS postorder, with
/// roots and edges taken in order.
///
/// `edge(node, i)` is the node's `i`th edge: `None` past the last, and
/// `Some(None)` for an edge that leads to no node. `done` nodes are leaves;
/// every node is `done` on return.
pub fn components<E>(
    done: &mut [bool],
    mut edge: impl FnMut(usize, usize) -> Result<Option<Option<usize>>, E>,
    mut emit: impl FnMut(&[usize], bool) -> Result<(), E>,
) -> Result<(), E> {
    let n = done.len();
    let mut state = Tarjan {
        order: vec![Tarjan::UNSEEN; n],
        low: vec![0; n],
        open: vec![false; n],
        looped: vec![false; n],
        pending: Vec::new(),
        calls: Vec::new(),
        next: 0,
    };
    let mut members = Vec::new();
    for root in 0..n {
        if done[root] || state.order[root] != Tarjan::UNSEEN {
            continue;
        }
        state.visit(root);
        while let Some(&mut (node, ref mut cursor)) = state.calls.last_mut() {
            let i = *cursor;
            *cursor += 1;
            if let Some(target) = edge(node, i)? {
                let Some(target) = target else { continue };
                if target == node {
                    state.looped[node] = true;
                } else if !done[target] {
                    if state.order[target] == Tarjan::UNSEEN {
                        state.visit(target);
                    } else if state.open[target] {
                        state.low[node] = state.low[node].min(state.order[target]);
                    }
                }
                continue;
            }
            state.calls.pop();
            if let Some(&(parent, _)) = state.calls.last() {
                state.low[parent] = state.low[parent].min(state.low[node]);
            }
            if state.low[node] != state.order[node] {
                continue;
            }
            members.clear();
            loop {
                let member = state.pending.pop().expect("component root is pending");
                state.open[member] = false;
                members.push(member);
                if member == node {
                    break;
                }
            }
            members.sort_unstable();
            emit(&members, members.len() > 1 || state.looped[node])?;
            for &member in &members {
                done[member] = true;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(edges: &[&[usize]], done: &mut [bool]) -> Vec<(Vec<usize>, bool)> {
        let mut out = Vec::new();
        components::<()>(
            done,
            |node, i| Ok(edges[node].get(i).map(|&t| Some(t))),
            |members, cycle| {
                out.push((members.to_vec(), cycle));
                Ok(())
            },
        )
        .unwrap();
        out
    }

    #[test]
    fn acyclic_graphs_come_out_in_dfs_postorder() {
        let edges: &[&[usize]] = &[&[2, 1], &[], &[1], &[0]];
        let order: Vec<_> = run(edges, &mut [false; 4]).into_iter().map(|(m, c)| (m[0], c)).collect();
        assert_eq!(order, [(1, false), (2, false), (0, false), (3, false)]);
    }

    #[test]
    fn cycles_are_units_after_their_dependencies() {
        // 0 -> 1 <-> 3 -> 2, 4 -> 4, 5 -> 0; 2 is already done.
        let edges: &[&[usize]] = &[&[1], &[3], &[], &[1, 2], &[4], &[0]];
        let mut done = [false, false, true, false, false, false];
        let out = run(edges, &mut done);
        assert_eq!(out, [(vec![1, 3], true), (vec![0], false), (vec![4], true), (vec![5], false)]);
        assert!(done.iter().all(|&d| d));
    }

    #[test]
    fn errors_stop_the_walk() {
        let mut done = [false; 2];
        let result = components(&mut done, |_, _| Err("bad"), |_, _| Ok(()));
        assert_eq!(result, Err("bad"));
    }
}
