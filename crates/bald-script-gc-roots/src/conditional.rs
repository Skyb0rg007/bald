//! Prune only branches whose conditions are already provable before layout.
use bald_script_expr::{Assign, Expr};
use bald_script_sections::Sections;
use rustc_hash::FxHashSet;

/// Whether a symbol is known to have no definition before layout.
pub(super) type Absent<'facts> = Option<&'facts dyn Fn(&[u8]) -> bool>;

pub(super) struct Reads<'a, 'facts> {
    earlier: FxHashSet<&'a [u8]>,
    source_order: bool,
    absent: Absent<'facts>,
    assigned: FxHashSet<&'a [u8]>,
    pub(super) unknown_defined: std::cell::Cell<bool>,
}

impl<'a, 'facts> Reads<'a, 'facts> {
    pub(super) fn new(sections: &'a Sections, absent: Absent<'facts>) -> Option<Self> {
        if sections.lld || !sections.symbol_assignments().any(|a| a.provide) {
            return None;
        }
        let conditional = std::cell::Cell::new(false);
        let _ = sections.refs(|expr, _| {
            if !conditional.get() && expr.any(&|node| matches!(node, Expr::Cond(..))) {
                conditional.set(true);
            }
        });
        conditional.get().then(|| Self {
            earlier: FxHashSet::default(),
            absent,
            unknown_defined: std::cell::Cell::new(false),
            assigned: absent.map_or_else(FxHashSet::default, |_| {
                let numeric_cli = crate::cli::numeric_names(sections);
                sections
                    .symbol_assignments()
                    .map(|assignment| assignment.name.as_bytes())
                    .filter(|name| !numeric_cli.contains(name))
                    .collect()
            }),
            source_order: sections.inserts.is_empty() && !sections.match_source_order,
        })
    }

    pub(super) fn observe(&mut self, assignment: &'a Assign) {
        // Ordinary earlier assignments built only from already-defined values
        // define their name regardless of the final layout address. PROVIDE
        // activation, unknown inputs and replayed order remain uncertain.
        if self.source_order
            && !assignment.provide
            && !assignment.is_dot()
            && !assignment.overlay_boundary
            && self.known_expression(&assignment.expr)
        {
            self.earlier.insert(assignment.name.as_bytes());
        }
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    fn known_expression(&self, expression: &Expr) -> bool {
        match expression {
            Expr::Num(_) | Expr::Dot => true,
            Expr::Sym(name) => self.earlier.contains(name.as_bytes()),
            Expr::Absolute(_) | Expr::Align(..) | Expr::Max(..) | Expr::Min(..) => {
                expression.children().all(|child| self.known_expression(child))
            }
            _ => false,
        }
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    fn condition(&self, expression: &Expr) -> Option<bool> {
        match expression {
            Expr::Num(value) => Some(*value != 0),
            Expr::Defined(name) => {
                if self.earlier.contains(name.as_bytes()) {
                    Some(true)
                } else {
                    self.unknown_defined.set(true);
                    (self.source_order
                        && !self.assigned.contains(name.as_bytes())
                        && self.absent.is_some_and(|absent| absent(name.as_bytes())))
                    .then_some(false)
                }
            }
            Expr::LogicalNot(inner) => self.condition(inner).map(|value| !value),
            _ => None,
        }
    }

    pub(super) fn collect(&self, expression: &'a Expr, out: &mut Vec<&'a [u8]>) {
        self.walk(expression, out, &mut Vec::new());
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    fn walk(&self, expression: &'a Expr, out: &mut Vec<&'a [u8]>, asserted: &mut Vec<&'a [u8]>) {
        match expression {
            Expr::Sym(name) if !asserted.contains(&name.as_bytes()) => out.push(name),
            Expr::Cond(condition, yes, no) => {
                // The predicate still reads its operands even when its value
                // is certain; only the unselected branch loses demand.
                self.walk(condition, out, asserted);
                let value = self.condition(condition);
                let (guard, then, other, value) = match condition.as_ref() {
                    Expr::Defined(name) => (Some(name.as_bytes()), yes, no, value),
                    Expr::LogicalNot(inner) => match inner.as_ref() {
                        Expr::Defined(name) => (Some(name.as_bytes()), no, yes, value.map(|v| !v)),
                        _ => (None, yes, no, value),
                    },
                    _ => (None, yes, no, value),
                };
                if value != Some(false) {
                    asserted.extend(guard);
                    self.walk(then, out, asserted);
                    if guard.is_some() {
                        asserted.pop();
                    }
                }
                if value != Some(true) {
                    self.walk(other, out, asserted);
                }
            }
            _ => {
                for child in expression.children() {
                    self.walk(child, out, asserted);
                }
            }
        }
    }
}

pub(super) fn collect<'a>(expression: &'a Expr, lld: bool, selected: &Option<Reads<'a, '_>>, out: &mut Vec<&'a [u8]>) {
    match selected {
        Some(selected) => selected.collect(expression, out),
        None => expression.extraction_refs(out, lld),
    }
}
