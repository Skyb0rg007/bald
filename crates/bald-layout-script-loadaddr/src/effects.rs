//! Conservative transitive AT effects, prepared once rather than per query.
use bald_script_expr::Expr;
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

#[derive(Clone, Debug, Default)]
pub struct Index(FxHashMap<Vec<u8>, u8>);
impl Index {
    pub fn contains(&self, name: &[u8]) -> bool {
        self.0.get(name).is_some_and(|bits| bits & 1 != 0)
    }
    pub fn stable(&self, name: &[u8]) -> bool {
        self.0.get(name).is_none_or(|bits| bits & 2 == 0)
    }
}
pub fn classify<'a>(expressions: impl Iterator<Item = (&'a [u8], &'a Expr)>) -> Index {
    let mut reverse: FxHashMap<Vec<u8>, Vec<Vec<u8>>> = FxHashMap::default();
    let mut flags: FxHashMap<Vec<u8>, u8> = FxHashMap::default();
    let mut queue = VecDeque::new();
    for (name, expression) in expressions {
        let effect = Cell::new(0u8);
        let dependencies = RefCell::new(Vec::new());
        expression.any(&|node| {
            if matches!(
                node,
                Expr::SizeOfHeaders | Expr::Assert(..) | Expr::DataSegmentAlign(..) | Expr::DataSegmentRelroEnd(..)
            ) {
                effect.set(effect.get() | 1);
            }
            if matches!(node, Expr::DataSegmentAlign(..)) {
                effect.set(effect.get() | 2);
            }
            if let Expr::LoadAddr(target) = node {
                dependencies.borrow_mut().push(target.as_bytes().to_vec());
            }
            false
        });
        for dependency in dependencies.into_inner() {
            reverse.entry(dependency).or_default().push(name.to_vec());
        }
        if effect.get() != 0 {
            let bits = flags.entry(name.to_vec()).or_default();
            if (*bits | effect.get()) != *bits {
                *bits |= effect.get();
                queue.push_back(name.to_vec());
            }
        }
    }
    while let Some(name) = queue.pop_front() {
        let inherited = flags[&name];
        for dependent in reverse.get(&name).into_iter().flatten() {
            let bits = flags.entry(dependent.clone()).or_default();
            if (*bits | inherited) != *bits {
                *bits |= inherited;
                queue.push_back(dependent.clone());
            }
        }
    }
    Index(flags)
}
