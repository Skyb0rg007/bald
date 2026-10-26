//! The references diagnose assignment arithmetic before final placement.
//! This pass leaves unknown object/region values deferred and only propagates
//! arithmetic diagnostics. It runs only for scripts containing division.
use bald_script_expr::{Assign, Env, Expr, SectionRef, eval::eval_in_section};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, SecCommand};
use std::cell::{Cell, RefCell};

fn divides(expr: &Expr) -> bool {
    expr.any(&|node| match node {
        Expr::Bin(BinOp::Div | BinOp::Mod, _, _) => true,
        Expr::Chain(_, tail) => tail
            .iter()
            .any(|(op, _)| matches!(op, BinOp::Div | BinOp::Mod)),
        _ => false,
    })
}

/// Link-time values unavailable to the grammar parser.
pub trait Inputs {
    fn symbol(&self, name: &[u8], body: bool) -> Option<u64>;
    fn defined(&self, name: &[u8]) -> bool;
    fn max_page_size(&self) -> u64;
    fn common_page_size(&self) -> u64;
}

pub fn check(
    sections: &bald_script_sections::Sections,
    lld: bool,
    used: &dyn Fn(&Assign) -> bool,
    inputs: Option<&dyn Inputs>,
) -> Result<(), bald_error::Diagnostic> {
    let assignments = || {
        sections
            .commands
            .iter()
            .flat_map(|command| {
                let (top, body) = match command {
                    Command::Assign(assignment) => (Some((assignment, false)), &[][..]),
                    Command::Output(output) => (None, output.body.as_slice()),
                    _ => (None, &[][..]),
                };
                top.into_iter()
                    .chain(body.iter().filter_map(|command| match command {
                        SecCommand::Assign(assignment) => Some((assignment, true)),
                        _ => None,
                    }))
            })
            .filter(|(assignment, _)| used(assignment))
    };
    if !assignments().any(|(assignment, _)| divides(&assignment.expr)) {
        return Ok(());
    }
    let assignments: Vec<_> = assignments().collect();
    for (cursor, (assignment, _)) in assignments.iter().enumerate() {
        if !divides(&assignment.expr) {
            continue;
        }
        for zero_symbols in [true, false] {
            if zero_symbols && !lld {
                continue;
            }
            let env = Early {
                zero_symbols,
                saw_place: Cell::new(false),
                unknown_sections: Cell::new(0),
                assignments: &assignments,
                cursor: Cell::new(cursor),
                lld,
                inputs,
                stack: RefCell::new(Vec::new()),
                unavailable: Cell::new(false),
            };
            if let Err(error) = env.evaluate(&assignment.expr) {
                let diagnostic = error.to_string();
                if !env.unavailable.get()
                    && env.unknown_sections.get() == 0
                    && (diagnostic.contains("division by zero")
                        || diagnostic.contains("modulo by zero"))
                {
                    return Err(error.to_string().into());
                }
            }
        }
    }
    Ok(())
}

struct Early<'a> {
    assignments: &'a [(&'a Assign, bool)],
    cursor: Cell<usize>,
    lld: bool,
    inputs: Option<&'a dyn Inputs>,
    zero_symbols: bool,
    saw_place: Cell<bool>,
    unknown_sections: Cell<u32>,
    stack: RefCell<Vec<usize>>,
    unavailable: Cell<bool>,
}
impl Early<'_> {
    fn evaluate(&self, expr: &Expr) -> bald_error::Result<u64> {
        let body = self.assignments[self.cursor.get()].1;
        eval_in_section(expr, self, body.then_some(&SectionRef::Undefined)).map(|value| value.0)
    }
}
impl Env for Early<'_> {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        self.saw_place.set(true);
        0
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        let prior = self.assignments[..self.cursor.get()]
            .iter()
            .rposition(|(assignment, _)| assignment.name == name);
        let index = prior.or_else(|| {
            self.assignments
                .iter()
                .position(|(assignment, _)| assignment.name == name)
        });
        let Some(index) = index else {
            return self
                .inputs?
                .symbol(name, self.assignments[self.cursor.get()].1);
        };
        if index >= self.cursor.get() && self.lld {
            return Some(0);
        }
        if self.stack.borrow().contains(&index) {
            return None;
        }
        self.stack.borrow_mut().push(index);
        let cursor = self.cursor.replace(index);
        let outer_place = self.saw_place.replace(false);
        let value = self.evaluate(&self.assignments[index].0.expr).ok();
        let dependent = self.saw_place.replace(outer_place);
        self.saw_place.set(outer_place || dependent);
        let value = if self.zero_symbols && dependent {
            value.map(|_| 0)
        } else {
            value
        };
        self.cursor.set(cursor);
        self.stack.borrow_mut().pop();
        value
    }
    fn section(&self, _name: &[u8]) -> Option<(u64, u64)> {
        self.saw_place.set(true);
        if !self.lld {
            self.unknown_sections.set(self.unknown_sections.get() + 1);
        }
        Some((0, 0))
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        if !self.lld {
            self.unknown_sections
                .set(self.unknown_sections.get().saturating_sub(1));
        }
        name.into()
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        if !self.lld && !matches!(section, SectionRef::Undefined) {
            self.unavailable.set(true);
        }
        Some((0, 0))
    }
    fn section_exists(&self, _name: &[u8]) -> bool {
        true
    }
    fn section_align(&self, _name: &[u8]) -> Option<u64> {
        if !self.lld {
            self.unavailable.set(true);
        }
        Some(1)
    }
    fn headers_size(&self) -> u64 {
        if !self.lld {
            self.unavailable.set(true);
        }
        0
    }
    fn max_page_size(&self) -> u64 {
        match self.inputs {
            Some(inputs) => inputs.max_page_size(),
            None => {
                self.unavailable.set(true);
                0
            }
        }
    }
    fn common_page_size(&self) -> u64 {
        match self.inputs {
            Some(inputs) => inputs.common_page_size(),
            None => {
                self.unavailable.set(true);
                0
            }
        }
    }
    fn defined(&self, name: &[u8]) -> bool {
        if self.inputs.is_none() {
            self.unavailable.set(true);
        }
        self.assignments[..self.cursor.get()]
            .iter()
            .any(|(assignment, _)| assignment.name == name)
            || self.inputs.is_some_and(|inputs| inputs.defined(name))
    }
}
