//! Resolve branch conditions whose values are known before layout. A layout
//! read invalidates the result, so provisional addresses never select a type.
use std::cell::Cell;

use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bald_script_env::BaseEnv;
use bald_script_expr::Expr;
use rustc_hash::FxHashMap;

pub(super) fn value(
    expr: &Expr,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    defined: &dyn Fn(&[u8]) -> bool,
    assigned: &dyn Fn(&[u8]) -> Option<Option<u64>>,
    lld: bool,
) -> Option<u64> {
    let env = Condition { lld, files, resolution, defined, assigned, known: Cell::new(true) };
    let value = bald_script_expr::eval(expr, &env).ok()?;
    env.known.get().then_some(value)
}

/// Constant assignment values at each point in the script. Constructed lazily
/// only when a type-selecting condition reads a symbol. Dependencies settle
/// iteratively, so forward chains and long reassignment histories do not grow
/// the call stack. Layout-dependent or cyclic values remain unknown.
pub(super) struct Assignments<'a> {
    history: FxHashMap<&'a [u8], Vec<usize>>,
    values: Vec<Option<u64>>,
}

impl<'a> Assignments<'a> {
    pub(super) fn new(
        assigned: &[(&'a [u8], &Expr)],
        files: &[FileRef<'_>],
        resolution: &Resolution<'_>,
        lld: bool,
    ) -> Self {
        let mut result = Self { history: FxHashMap::default(), values: vec![None; assigned.len()] };
        for (index, &(name, _)) in assigned.iter().enumerate() {
            result.history.entry(name).or_default().push(index);
        }
        let dependencies: Vec<Vec<usize>> = assigned
            .iter()
            .enumerate()
            .map(|(index, &(_, expr))| {
                let mut names = Vec::new();
                expr.value_refs(&mut names);
                let mut indices: Vec<_> = names.into_iter().filter_map(|name| result.target(name, index)).collect();
                indices.sort_unstable();
                indices.dedup();
                indices
            })
            .collect();
        let mut state = vec![0u8; assigned.len()];
        let mut stack = Vec::new();
        for start in 0..assigned.len() {
            stack.push((start, false));
            while let Some((index, finish)) = stack.pop() {
                if finish {
                    let defined = |name: &[u8]| {
                        result.history.get(name).map_or_else(
                            || {
                                resolution.lookup(name).is_some_and(|global| {
                                    !matches!(global.def, Definition::WeakUndef | Definition::DeferredUndef)
                                })
                            },
                            |history| history[0] < index,
                        )
                    };
                    let lookup = |name: &[u8]| result.value(name, index);
                    result.values[index] = value(assigned[index].1, files, resolution, &defined, &lookup, lld);
                    state[index] = 2;
                } else if state[index] == 0 {
                    state[index] = 1;
                    stack.push((index, true));
                    stack.extend(dependencies[index].iter().rev().map(|&dep| (dep, false)));
                }
            }
        }
        result
    }

    fn target(&self, name: &[u8], index: usize) -> Option<usize> {
        let history = self.history.get(name)?;
        let before = history.partition_point(|&prior| prior < index);
        Some(history[if before == 0 { history.len() - 1 } else { before - 1 }])
    }

    pub(super) fn value(&self, name: &[u8], index: usize) -> Option<Option<u64>> {
        self.target(name, index).map(|target| self.values[target])
    }
    pub(super) fn defined(&self, name: &[u8], index: usize, resolution: &Resolution<'_>) -> bool {
        self.history.get(name).map_or_else(
            || {
                resolution
                    .lookup(name)
                    .is_some_and(|g| !matches!(g.def, Definition::WeakUndef | Definition::DeferredUndef))
            },
            |history| history[0] < index,
        )
    }
}

struct Condition<'a, 'link> {
    lld: bool,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    defined: &'a dyn Fn(&[u8]) -> bool,
    assigned: &'a dyn Fn(&[u8]) -> Option<Option<u64>>,
    known: Cell<bool>,
}
impl Condition<'_, '_> {
    fn unknown(&self) -> u64 {
        self.known.set(false);
        0
    }
}
impl BaseEnv for Condition<'_, '_> {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        self.unknown()
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        if let Some(value) = (self.assigned)(name) {
            return value;
        }
        match self.resolution.lookup(name)?.def {
            Definition::Absolute { value, .. } => Some(value),
            Definition::Section(r) => {
                let symbol = &self.files[r.file.index()].symbols[r.sym.index()];
                symbol.is_abs().then_some(symbol.st_value)
            }
            Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => None,
        }
    }
    fn defined(&self, name: &[u8]) -> bool {
        (self.defined)(name)
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        self.unknown();
        None
    }
    fn headers_size(&self) -> u64 {
        self.unknown()
    }
    fn max_page_size(&self) -> u64 {
        self.unknown()
    }
    fn common_page_size(&self) -> u64 {
        self.unknown()
    }
}
