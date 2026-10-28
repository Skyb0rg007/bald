//! Which symbols a script assigns outside SECTIONS keep their value when
//! the image moves.
//!
//! GNU PIC relocations follow the evaluator's section provenance. LLD also
//! preserves movable aliases through arithmetic. Independently track expressions
//! whose numeric values stay fixed when addresses move, for relaxation planning.
//! `--defsym name=expr` is such an assignment.

use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bald_script_env::{BaseEnv, SectionRef};
use bald_script_expr::Expr;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::{Cell, RefCell};

/// Where the stand-in addresses start, and every size: nonzero, so a
/// division by a size does not fail where the real evaluation would not.
const PROBE: u64 = 0x10_0000;
/// How far the second evaluation moves every address.
const SHIFT: u64 = 0x1_0000_0000;

/// The globals a script's assignments give a value that does not
/// move with the image, ascending.
pub struct AssignmentKinds {
    pub absolute: Vec<bald_input_types::GlobalId>,
    pub fixed: Vec<bald_input_types::GlobalId>,
}
pub fn absolute_assignments(
    script: &Sections,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    lld: bool,
) -> AssignmentKinds {
    // The last assignment to a name is the one that counts.
    let effective: FxHashSet<_> = script
        .effective_assignments()
        .filter(|a| a.provide)
        .filter(|a| {
            resolution
                .lookup(a.name.as_bytes())
                .is_some_and(|g| matches!(g.def, Definition::LinkerDefined))
        })
        .map(|a| a.id)
        .collect();
    let mut assigned: FxHashMap<&[u8], &Expr> = FxHashMap::default();
    let mut nodes = Vec::new();
    let mut history: FxHashMap<&[u8], Vec<usize>> = FxHashMap::default();
    for (command_index, command) in script.commands().iter().enumerate() {
        let (top, body, section) = match command {
            Command::Assign(a) => (Some(a), &[][..], None),
            Command::Output(o) if !script.dropped(command_index) => {
                (None, o.body.as_slice(), Some(o.name.as_bytes()))
            }
            Command::Output(_) | Command::Discard(_) | Command::Assert(..) => continue,
        };
        for assign in top
            .into_iter()
            .chain(body.iter().filter_map(|item| match item {
                SecCommand::Assign(a) => Some(a),
                SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
            }))
        {
            if assign.is_dot() || (assign.provide && !effective.contains(&assign.id)) {
                continue;
            }
            history.entry(&assign.name).or_default().push(nodes.len());
            nodes.push((&assign.expr, section));
            assigned.insert(&assign.name, &assign.expr);
        }
    }
    let rejected = if resolution.rejected_symbols.is_empty() {
        rustc_hash::FxHashSet::default()
    } else {
        bald_script_rejected::extend_absolute(script, resolution, &mut assigned)
    };
    // Rejected descriptions may replace a top-level assignment. Keep their
    // final expression as a node too, without losing earlier assignments.
    for (&name, &expr) in &assigned {
        if history
            .get(name)
            .and_then(|h| h.last())
            .is_none_or(|&i| !std::ptr::eq(nodes[i].0, expr))
        {
            history.entry(name).or_default().push(nodes.len());
            nodes.push((expr, None));
        }
    }
    let probe = |base| Probe {
        script,
        files,
        resolution,
        nodes: &nodes,
        history: &history,
        base,
        values: RefCell::new(vec![None; nodes.len()]),
        pending: Cell::new(None),
    };
    let (low, high) = (probe(PROBE), probe(PROBE + SHIFT));
    // Seed preceding assignments in document order: a long sequence of x=x+1
    // reads cached values instead of recursively traversing its whole history.
    for index in 0..nodes.len() {
        low.value(index);
        high.value(index);
    }
    let classify = |fixed: bool| {
        let mut absolute: Vec<_> = (assigned.keys())
            .filter(|name| !script.default_overrides(name))
            .filter(|name| {
                !rejected.contains(**name)
                    || matches!(
                        bald_script_expr::eval::eval_in_section(
                            assigned[*name],
                            &At {
                                probe: &low,
                                index: usize::MAX
                            },
                            Some(&bald_script_env::SectionRef::Undefined)
                        ),
                        Ok((_, bald_script_expr::eval::SymbolSection::Absolute))
                    )
            })
            .filter(|name| {
                let index = *history[*name].last().unwrap();
                // Inside an output section ld keeps a number section-relative,
                // so only a top-level expression is judged by its form.
                if !fixed && !lld {
                    return matches!(low.section(index), Some(SymbolSection::Absolute));
                }
                (!fixed && nodes[index].1.is_none() && absolute_result(nodes[index].0))
                    || low
                        .value(index)
                        .is_some_and(|v| Some(v) == high.value(index))
            })
            .filter_map(|name| resolution.lookup_idx(name))
            .filter(|g| matches!(resolution.globals[g.index()].def, Definition::LinkerDefined))
            .collect();
        if !absolute.is_empty() && !resolution.linker_aliases.is_empty() {
            let mut fixed: FxHashSet<_> = absolute.iter().copied().collect();
            // Resolution records targets before their dependent aliases. Keep
            // that linear order so even a long chain inherits fixedness without
            // another expression walk or recursion.
            for &(alias, target) in &resolution.linker_aliases {
                // An implicit script may assign the alias itself. Its evaluated
                // assignment takes precedence, just as it does during layout.
                if !assigned.contains_key(alias)
                    && resolution
                        .lookup_idx(target)
                        .is_some_and(|id| fixed.contains(&id))
                    && let Some(id) = resolution.lookup_idx(alias)
                    && fixed.insert(id)
                {
                    absolute.push(id);
                }
            }
        }
        absolute.sort_unstable();
        absolute
    };
    AssignmentKinds {
        absolute: classify(false),
        fixed: classify(true),
    }
}

/// Is the expression's result absolute whatever its operands are, as both
/// ld and lld make it: `ABSOLUTE(_start)`, `LOADADDR(.data)`,
/// `MAX(_start, 1)`, `_start * 2`, `0 - _start`. Such a value is no address
/// in the image even when it changes with one, so nothing relocates it.
/// False means "not known": `dv + 8` and `dv - dv` are left to the probes.
#[expect(clippy::wildcard_enum_match_arm)]
fn absolute_result(expr: &Expr) -> bool {
    use bald_script_operators::BinOp;
    // ld and lld keep the left operand's section through `+`, `-` (from an
    // absolute left operand nothing), `&`, `|` and `^`; the rest compute a
    // plain number.
    let apply = |left: bool, op: BinOp, right: &Expr| match op {
        BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor => left && absolute_result(right),
        BinOp::Sub => left,
        _ => true,
    };
    match expr {
        Expr::Num(_)
        | Expr::Absolute(_)
        | Expr::LoadAddr(_)
        | Expr::SizeOf(_)
        | Expr::AlignOf(_)
        | Expr::Length(_)
        | Expr::SizeOfHeaders
        | Expr::Defined(_)
        | Expr::Constant(_)
        | Expr::Max(..)
        | Expr::Min(..)
        | Expr::Log2Ceil(_)
        | Expr::Neg(_)
        | Expr::Not(_)
        | Expr::LogicalNot(_) => true,
        Expr::Bin(op, left, right) => apply(absolute_result(left), *op, right),
        Expr::Chain(first, rest) => (rest.iter())
            .fold(absolute_result(first), |left, (op, right)| {
                apply(left, *op, right)
            }),
        _ => false,
    }
}

type ProbeValue = Option<Option<(u64, SymbolSection)>>;
/// The link with every address at `base`.
struct Probe<'a, 'link> {
    script: &'a Sections,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    nodes: &'a [(&'a Expr, Option<&'a [u8]>)],
    history: &'a FxHashMap<&'a [u8], Vec<usize>>,
    base: u64,
    /// Each assignment's value: None until visited, Some(None) while being
    /// evaluated or on error. Cycles remain conservatively movable.
    values: RefCell<Vec<ProbeValue>>,
    pending: Cell<Option<usize>>,
}

impl Probe<'_, '_> {
    fn section(&self, index: usize) -> Option<SymbolSection> {
        self.value(index)?;
        self.values.borrow()[index]
            .as_ref()?
            .as_ref()
            .map(|value| value.1.clone())
    }
    fn symbol_index(&self, name: &[u8], current: usize) -> Option<usize> {
        let indices = self.history.get(name)?;
        let before = indices.partition_point(|&index| index < current);
        Some(
            indices[if before == 0 {
                indices.len() - 1
            } else {
                before - 1
            }],
        )
    }
    fn definition_value(&self, definition: Definition) -> Option<u64> {
        match definition {
            Definition::Section(r) => {
                let symbol = &self.files[r.file.index()].symbols[r.sym.index()];
                Some(if symbol.is_abs() {
                    symbol.st_value
                } else {
                    self.base
                })
            }
            Definition::Absolute { value, .. } => Some(value),
            Definition::Common { .. } | Definition::DiscardedCommon { .. } => Some(0),
            Definition::WeakUndef | Definition::DeferredUndef => None,
            Definition::LinkerDefined | Definition::Dynamic { .. } => Some(self.base),
        }
    }
    // Symbol reads request work rather than recursively entering another
    // evaluator. Retry the parent after its requested dependency is cached;
    // only operands actually read (including conditional branches) are visited.
    fn read(&self, index: usize) -> Option<u64> {
        match self.values.borrow()[index] {
            Some(ref value) => value.as_ref().map(|value| value.0),
            None => {
                if self.pending.get().is_none() {
                    self.pending.set(Some(index));
                }
                None
            }
        }
    }
    fn value(&self, root: usize) -> Option<u64> {
        if let Some(ref known) = self.values.borrow()[root] {
            return known.as_ref().map(|value| value.0);
        }
        self.values.borrow_mut()[root] = Some(None);
        let mut stack = Vec::new();
        let mut index = root;
        loop {
            self.pending.set(None);
            let (expr, section) = self.nodes[index];
            let value = bald_script_expr::eval::eval_in_section(
                expr,
                &At { probe: self, index },
                section.map(bald_script_env::SectionRef::from).as_ref(),
            )
            .ok();
            if let Some(dependency) = self.pending.take() {
                self.values.borrow_mut()[dependency] = Some(None);
                stack.push(index);
                index = dependency;
            } else {
                let number = value.as_ref().map(|value| value.0);
                self.values.borrow_mut()[index] = Some(value);
                match stack.pop() {
                    Some(parent) => index = parent,
                    None => return number,
                }
            }
        }
    }
}

struct At<'a, 'script, 'link> {
    probe: &'a Probe<'script, 'link>,
    index: usize,
}

impl BaseEnv for At<'_, '_, '_> {
    fn dot(&self) -> u64 {
        self.probe.base
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        if let Some(indices) = self.probe.history.get(name) {
            // A read sees the preceding assignment, or a forward definition
            // if none precedes it. In particular x=x reads the earlier x.
            let before = indices.partition_point(|&i| i < self.index);
            if before == 0
                && indices[0] == self.index
                && let Some(original) = self
                    .probe
                    .resolution
                    .lookup_idx(name)
                    .and_then(|id| self.probe.resolution.original_script_defs.get(&id))
            {
                return self.probe.definition_value(*original);
            }
            let index = indices[if before == 0 {
                indices.len() - 1
            } else {
                before - 1
            }];
            return self.probe.read(index).or_else(|| {
                // Preserve the fixedness of a final defining seed in a
                // forward cycle. Only movement matters here, not the
                // provisional numeric answer for the cycle.
                let last = *indices.last().unwrap();
                (last != index).then(|| self.probe.read(last)).flatten()
            });
        }
        self.probe
            .definition_value(self.probe.resolution.lookup(name)?.def)
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        if let Some(index) = self.probe.symbol_index(name, self.index) {
            return match self.probe.values.borrow()[index]
                .as_ref()?
                .as_ref()?
                .1
                .clone()
            {
                SymbolSection::Absolute => None,
                SymbolSection::Dot => Some(SectionRef::from(b".probe".as_slice())),
                SymbolSection::DotIn(section)
                | SymbolSection::Section(section)
                | SymbolSection::Input(section)
                | SymbolSection::BodyDot(section) => Some(section),
            };
        }
        let global = self.probe.resolution.lookup(name)?;
        match global.def {
            Definition::Section(reference) => {
                let object = self.probe.files[reference.file.index()];
                let symbol = object.symbols[reference.sym.index()];
                (!symbol.is_abs()).then(|| SectionRef::from(b".probe".as_slice()))
            }
            Definition::LinkerDefined | Definition::Common { .. } => {
                Some(SectionRef::from(b".probe".as_slice()))
            }
            Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => None,
        }
    }
    fn sane_expr(&self) -> bool {
        self.probe.script.sane_expr()
    }
    fn defined(&self, name: &[u8]) -> bool {
        if let Some(indices) = self.probe.history.get(name) {
            return indices[0] < self.index
                || self.probe.resolution.lookup_idx(name).is_some_and(|id| {
                    self.probe.resolution.original_script_defs.contains_key(&id)
                });
        }
        self.probe
            .resolution
            .lookup(name)
            .is_some_and(|g| !matches!(g.def, Definition::WeakUndef | Definition::DeferredUndef))
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((self.probe.base, PROBE))
    }
    // A region's origin and a segment's start are addresses in the image,
    // so they move with it: `__executable_start =
    // SEGMENT_START("text-segment", 0)` needs its RELATIVE in a PIE.
    fn region(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((self.probe.base, PROBE))
    }
    fn segment_start(&self, _: &str) -> Option<u64> {
        Some(self.probe.base)
    }
    fn headers_size(&self) -> u64 {
        PROBE
    }
    fn max_page_size(&self) -> u64 {
        PROBE
    }
    fn common_page_size(&self) -> u64 {
        PROBE
    }
}
