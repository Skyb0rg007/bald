use bald_pe_icf_types::{Node, Target};
use bald_pe_write_types::InputSectionRef;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::{Hash, Hasher};
pub fn fold(
    nodes: &[Node<'_>],
    targets: &[Target<'_>],
    classes: Vec<u32>,
    phase: &mut dyn FnMut(&str),
) -> FxHashMap<InputSectionRef, InputSectionRef> {
    fold_reusing(nodes, targets, classes, phase, None)
}
pub fn fold_reusing(
    nodes: &[Node<'_>],
    targets: &[Target<'_>],
    classes: Vec<u32>,
    phase: &mut dyn FnMut(&str),
    reuse: Option<&bald_relink_reuse::Session>,
) -> FxHashMap<InputSectionRef, InputSectionRef> {
    let classes = bald_icf_partition::retained::refine(
        classes,
        |i| {
            targets[nodes[i].targets.clone()]
                .iter()
                .chain(&nodes[i].children)
                .filter_map(|target| match target {
                    Target::Candidate(node, _) => Some(*node as usize),
                    _ => None,
                })
        },
        |i, classes| {
            let mut h = FxHasher::default();
            classes[i].hash(&mut h);
            for target in &targets[nodes[i].targets.clone()] {
                target.refined(classes).hash(&mut h);
            }
            nodes[i].children.len().hash(&mut h);
            for child in &nodes[i].children {
                child.refined(classes).hash(&mut h);
            }
            h.finish()
        },
        |a, b, classes| {
            classes[a] == classes[b]
                && targets[nodes[a].targets.clone()]
                    .iter()
                    .map(|t| t.refined(classes))
                    .eq(targets[nodes[b].targets.clone()]
                        .iter()
                        .map(|t| t.refined(classes)))
                && nodes[a]
                    .children
                    .iter()
                    .map(|t| t.refined(classes))
                    .eq(nodes[b].children.iter().map(|t| t.refined(classes)))
        },
        reuse,
        "pe-icf-components",
    );
    phase("pe-icf-refine");
    nodes
        .iter()
        .enumerate()
        .filter_map(|(i, node)| {
            let representative = nodes[classes[i] as usize].input;
            (node.input != representative).then_some((node.input, representative))
        })
        .collect()
}
