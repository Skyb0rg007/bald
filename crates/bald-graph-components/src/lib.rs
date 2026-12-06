//! Dependency graph traversal and strongly connected components.

/// A node's place in an iterative depth-first traversal.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, bytemuck::Zeroable)]
pub enum Visit {
    Unseen = 0,
    OnPath,
    Finished,
}

impl Visit {
    /// One zero-initialized byte per node, including for sparsely reached graphs.
    #[inline]
    pub fn unseen_nodes(count: usize) -> Vec<Self> {
        bytemuck::allocation::zeroed_vec(count)
    }
}

/// Tarjan's algorithm, iterative so long chains cannot exhaust the call
/// stack. `order` is a node's visit number, `low` the smallest visit number
/// it reaches within the component still being formed. The state carries
/// over between roots, so a caller can search from some roots only.
pub struct Components {
    order: Vec<u32>,
    low: Vec<u32>,
    open: Vec<bool>,
    looped: Vec<bool>,
    pending: Vec<usize>,
    calls: Vec<(usize, usize)>,
    members: Vec<usize>,
    next: u32,
}
impl Components {
    const UNSEEN: u32 = u32::MAX;
    /// State for a graph of `n` nodes.
    pub fn new(n: usize) -> Self {
        Self {
            order: vec![Self::UNSEEN; n],
            low: vec![0; n],
            open: vec![false; n],
            looped: vec![false; n],
            pending: Vec::new(),
            calls: Vec::new(),
            members: Vec::new(),
            next: 0,
        }
    }
    fn visit(&mut self, node: usize) {
        self.order[node] = self.next;
        self.low[node] = self.next;
        self.next += 1;
        self.open[node] = true;
        self.pending.push(node);
        self.calls.push((node, 0));
    }
    /// Pass each strongly connected component reachable from `root`
    /// through nodes not yet `done` to `emit`, as `components` does.
    pub fn search<E>(
        &mut self,
        root: usize,
        done: &mut [bool],
        mut edge: impl FnMut(usize, usize) -> Result<Option<Option<usize>>, E>,
        mut emit: impl FnMut(&[usize], bool) -> Result<(), E>,
    ) -> Result<(), E> {
        if done[root] || self.order[root] != Self::UNSEEN {
            return Ok(());
        }
        self.visit(root);
        while let Some(&mut (node, ref mut cursor)) = self.calls.last_mut() {
            let i = *cursor;
            *cursor += 1;
            if let Some(target) = edge(node, i)? {
                let Some(target) = target else { continue };
                if target == node {
                    self.looped[node] = true;
                } else if !done[target] {
                    if self.order[target] == Self::UNSEEN {
                        self.visit(target);
                    } else if self.open[target] {
                        self.low[node] = self.low[node].min(self.order[target]);
                    }
                }
                continue;
            }
            self.calls.pop();
            if let Some(&(parent, _)) = self.calls.last() {
                self.low[parent] = self.low[parent].min(self.low[node]);
            }
            if self.low[node] != self.order[node] {
                continue;
            }
            self.members.clear();
            loop {
                let member = self.pending.pop().expect("component root is pending");
                self.open[member] = false;
                self.members.push(member);
                if member == node {
                    break;
                }
            }
            self.members.sort_unstable();
            emit(&self.members, self.members.len() > 1 || self.looped[node])?;
            for &member in &self.members {
                done[member] = true;
            }
        }
        Ok(())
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
    let mut state = Components::new(done.len());
    for root in 0..done.len() {
        state.search(root, done, &mut edge, &mut emit)?;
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
