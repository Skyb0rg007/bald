//! The references diagnose assignment arithmetic before final placement.
//! This pass leaves unknown object/region values deferred and only propagates
//! arithmetic diagnostics. It runs only for scripts containing division.
pub mod defaults;
use bald_script_env::{BaseEnv, SectionRef};
use bald_script_expr::{Assign, AssignId, Expr, eval::eval_in_section};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, SecCommand};
use std::cell::{Cell, RefCell};

/// A literal nonzero divisor cannot acquire an early zero diagnostic.
#[expect(clippy::wildcard_enum_match_arm)]
fn needs_check(expr: &Expr) -> bool {
    expr.any(&|node| match node {
        Expr::Bin(BinOp::Div | BinOp::Mod, _, divisor) => !matches!(divisor.as_ref(), Expr::Num(value) if *value != 0),
        Expr::Chain(_, tail) => tail.iter().any(|(op, divisor)| {
            matches!(op, BinOp::Div | BinOp::Mod) && !matches!(divisor, Expr::Num(value) if *value != 0)
        }),
        _ => false,
    })
}

/// Ignore arithmetic whose divisors are already proven nonzero literals.
pub fn script_needs_check(sections: &bald_script_sections::Sections) -> bool {
    sections.commands().iter().any(|command| match command {
        Command::Assign(assignment) => needs_check(&assignment.expr),
        Command::Output(output) => output
            .body
            .iter()
            .any(|command| matches!(command, SecCommand::Assign(assignment) if needs_check(&assignment.expr))),
        Command::Discard(_) | Command::Assert(..) => false,
    })
}

/// Link-time values unavailable to the grammar parser.
pub trait Inputs {
    fn symbol(&self, name: &[u8], body: bool) -> Option<u64>;
    fn defined(&self, name: &[u8]) -> bool;
    fn defined_at(&self, name: &[u8], _assignment: &Assign) -> bool {
        self.defined(name)
    }
    fn observed_defined(&self, _name: &[u8], _assignment: AssignId) -> Option<bool> {
        None
    }
    fn max_page_size(&self) -> u64;
    fn common_page_size(&self) -> u64;
    fn relocatable(&self) -> bool {
        false
    }
    fn input_section(&self, _name: &[u8]) -> Option<(usize, usize)> {
        None
    }
}

pub fn check(
    sections: &bald_script_sections::Sections,
    lld: bool,
    used: &dyn Fn(&Assign) -> bool,
    inputs: Option<&dyn Inputs>,
) -> Result<(), bald_error::Diagnostic> {
    let assignments = || {
        sections
            .commands()
            .iter()
            .flat_map(|command| {
                let (top, body) = match command {
                    Command::Assign(assignment) => (Some((assignment, false)), &[][..]),
                    Command::Output(output) => (None, output.body.as_slice()),
                    Command::Discard(_) | Command::Assert(..) => (None, &[][..]),
                };
                top.into_iter().chain(body.iter().filter_map(|command| match command {
                    SecCommand::Assign(assignment) => Some((assignment, true)),
                    SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
                }))
            })
            .filter(|(assignment, _)| used(assignment) && (!assignment.provide || lld))
    };
    if !assignments().any(|(assignment, _)| needs_check(&assignment.expr)) {
        return Ok(());
    }
    let assignments: Vec<_> = assignments().collect();
    for (cursor, (assignment, _)) in assignments.iter().enumerate() {
        if !needs_check(&assignment.expr) {
            continue;
        }
        for (zero_symbols, section_address) in [(true, 0), (false, 0), (true, 1), (false, 1)] {
            if !lld && (zero_symbols || section_address != 0) {
                continue;
            }
            let env = Early {
                sections,
                section_address,
                first_input_section: Cell::new(None),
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
                // Only counter assignments wait for placement. Named assignments
                // retain early arithmetic diagnostics in both frontend dialects.
                if !(assignment.is_dot() && env.saw_place.get())
                    && !env.unavailable.get()
                    && env.unknown_sections.get() == 0
                    && (diagnostic.contains("division by zero") || diagnostic.contains("modulo by zero"))
                {
                    return Err(error.to_string().into());
                }
            }
        }
    }
    Ok(())
}

struct Early<'a> {
    sections: &'a bald_script_sections::Sections,
    assignments: &'a [(&'a Assign, bool)],
    cursor: Cell<usize>,
    lld: bool,
    inputs: Option<&'a dyn Inputs>,
    zero_symbols: bool,
    section_address: u64,
    first_input_section: Cell<Option<(usize, usize)>>,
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
impl BaseEnv for Early<'_> {
    /// Command-line segment bases reach the script after parsing. The parse
    /// check cannot see them; the link-time check reads them as layout does.
    fn segment_start(&self, name: &str) -> Option<u64> {
        if self.inputs.is_none() {
            self.unavailable.set(true);
            return None;
        }
        self.sections.overrides().segment(name)
    }
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        self.saw_place.set(true);
        0
    }
    /// GNU's first pass leaves one-operand `ALIGN` unevaluated, so it
    /// cannot prove a divisor zero there, unlike `.` or `ALIGN(., n)`.
    fn align_dot(&self) -> u64 {
        if !self.lld {
            self.unavailable.set(true);
        }
        self.dot()
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        let prior = self.assignments[..self.cursor.get()].iter().rposition(|(assignment, _)| assignment.name == name);
        let index = prior.or_else(|| self.assignments.iter().position(|(assignment, _)| assignment.name == name));
        let Some(index) = index else {
            let inputs = self.inputs?;
            let value = inputs.symbol(name, self.assignments[self.cursor.get()].1)?;
            // GNU must resolve absolute bases before combining distinct
            // input sections; their provisional offsets cannot prove zero.
            if !self.lld
                && !inputs.relocatable()
                && let Some(section) = inputs.input_section(name)
            {
                if self.first_input_section.get().is_some_and(|first| first != section) {
                    self.unavailable.set(true);
                }
                self.first_input_section.set(Some(section));
            }
            return Some(value);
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
        let value = if self.zero_symbols && dependent { value.map(|_| 0) } else { value };
        self.cursor.set(cursor);
        self.stack.borrow_mut().pop();
        value
    }
    fn section(&self, _name: &[u8]) -> Option<(u64, u64)> {
        self.saw_place.set(true);
        let body = self.assignments[self.cursor.get()].1;
        if !self.lld && !(body && self.inputs.is_some_and(Inputs::relocatable)) {
            self.unknown_sections.set(self.unknown_sections.get() + 1);
        }
        Some((self.section_address, 0))
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        if !self.lld {
            self.unknown_sections.set(self.unknown_sections.get().saturating_sub(1));
        }
        name.into()
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        if !self.lld && !matches!(section, SectionRef::Undefined) {
            self.unavailable.set(true);
        }
        Some((if matches!(section, SectionRef::Undefined) { 0 } else { self.section_address }, 0))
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
        if self.sections.cli_defined.contains(self.sections.lld, name) {
            return true;
        }
        if let Some(value) =
            self.inputs.and_then(|inputs| inputs.observed_defined(name, self.assignments[self.cursor.get()].0.id))
        {
            return value;
        }
        if self.inputs.is_none() {
            self.unavailable.set(true);
        }
        self.sections.cli_defined.contains(self.lld, name)
            || self.assignments[..self.cursor.get()].iter().any(|(assignment, _)| assignment.name == name)
            || self.inputs.is_some_and(|inputs| inputs.defined_at(name, self.assignments[self.cursor.get()].0))
    }
}

/// The phase-specific question an ordered input observation answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FactKind {
    Defined,
    Reference,
    Provide,
    /// An unconditional assignment becomes a definition at this input boundary.
    Assignment,
    Default {
        command: usize,
        phase: DefaultPhase,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DefaultPhase {
    Before,
    After,
}
/// One typed input observation before an assignment is processed.
/// Producers sort observations by kind, assignment, and name.
#[derive(Clone, Debug)]
pub struct Defined {
    pub kind: FactKind,
    pub boundary: usize,
    pub assignment: Option<bald_script_expr::AssignId>,
    pub name: Vec<u8>,
    pub value: bool,
}

pub fn observed_defined(facts: &[Defined], assignment: AssignId, name: &[u8]) -> Option<bool> {
    facts
        .binary_search_by(|fact| {
            fact.kind
                .cmp(&FactKind::Defined)
                .then_with(|| fact.assignment.cmp(&Some(assignment)))
                .then_with(|| fact.name.as_slice().cmp(name))
        })
        .ok()
        .map(|index| facts[index].value)
}
/// Preserve ordered CLI definitions (including same-position defsym ties).
/// Only DEFINED operands are probed; ordinary symbol tables are never scanned
/// for scripts without such a query.
#[cold]
#[inline(never)]
pub fn observe_definitions(
    sections: &bald_script_sections::Sections,
    definitions: &[(Vec<u8>, usize, bool)],
    input: &dyn Fn(&[u8], usize) -> bool,
) -> Vec<Defined> {
    if !needs_definitions(sections) {
        return Vec::new();
    }
    // Flat successor links avoid a per-name allocation or a quadratic scan
    // when an explicit script contains many assignments.
    let mut positions = std::collections::HashMap::new();
    let mut next = vec![usize::MAX; definitions.len()];
    for (index, (name, _, provide)) in definitions.iter().enumerate().rev() {
        let entry = positions.entry(name.as_slice()).or_insert((usize::MAX, usize::MAX));
        next[index] = entry.0;
        entry.0 = index;
        if !provide {
            entry.1 = index;
        }
    }
    let mut facts = Vec::new();
    for assignment in sections.effective_assignments() {
        let Some(entry) = positions.get_mut(assignment.name.as_bytes()) else {
            continue;
        };
        let at = entry.0;
        if at == usize::MAX {
            continue;
        }
        entry.0 = next[at];
        let boundary = definitions[at].1;
        let names = RefCell::new(Vec::new());
        assignment.expr.any(&|expr| {
            if let Expr::Defined(name) = expr {
                names.borrow_mut().push(name.as_bytes().to_vec());
            }
            false
        });
        let mut names = names.into_inner();
        names.sort_unstable();
        names.dedup();
        for name in names {
            let value = positions
                .get(name.as_slice())
                .is_some_and(|&(_, first)| first != usize::MAX && (definitions[first].1, first) < (boundary, at))
                || input(&name, boundary);
            facts.push(Defined { kind: FactKind::Defined, boundary, assignment: Some(assignment.id), name, value });
        }
    }
    facts.sort_unstable_by(|a, b| a.assignment.cmp(&b.assignment).then_with(|| a.name.cmp(&b.name)));
    facts
}

pub fn needs_definitions(sections: &bald_script_sections::Sections) -> bool {
    sections.effective_assignments().any(|assignment| assignment.expr.any(&|expr| matches!(expr, Expr::Defined(_))))
}

/// Retained DSO definitions are visible to DEFINED regardless of input order.
/// Clone only when a retained provider makes a previously false fact true.
#[cold]
pub fn with_dso_definitions(facts: Option<&Vec<Defined>>, definitions: &[(Vec<u8>, usize)]) -> Option<Vec<Defined>> {
    if definitions.is_empty() {
        return None;
    }
    let facts = facts?;
    let mut completed: Option<Vec<Defined>> = None;
    for (index, fact) in facts.iter().enumerate().filter(|(_, fact)| fact.kind == FactKind::Defined && !fact.value) {
        // A self-default observes its pre-assignment value even when opening
        // demand was inactive and only final DSO demand selects the PROVIDE.
        if fact.assignment.is_some_and(|id| {
            let first = facts.partition_point(|f| (f.kind, f.assignment) < (FactKind::Provide, Some(id)));
            facts[first..]
                .iter()
                .take_while(|f| f.kind == FactKind::Provide && f.assignment == Some(id))
                .any(|f| f.name == fact.name)
        }) {
            continue;
        }
        if definitions.binary_search_by(|(name, _)| name.cmp(&fact.name)).is_ok() {
            completed.get_or_insert_with(|| facts.clone())[index].value = true;
        }
    }
    completed
}

/// A preceding undefined input has already activated this user PROVIDE.
pub fn input_provided(facts: Option<&Vec<Defined>>, assignment: bald_script_expr::AssignId) -> bool {
    facts.is_some_and(|facts| provided_at(facts, assignment))
}
/// The same activation lookup for an evaluation environment's borrowed slice.
pub fn provided_at(facts: &[Defined], assignment: bald_script_expr::AssignId) -> bool {
    let first = facts.partition_point(|fact| (fact.kind, fact.assignment) < (FactKind::Provide, Some(assignment)));
    facts[first..]
        .iter()
        .take_while(|fact| fact.kind == FactKind::Provide && fact.assignment == Some(assignment))
        .any(|fact| fact.value)
}
/// Whether an activated user PROVIDE supplies the final conditional name.
pub fn name_provided(facts: Option<&Vec<Defined>>, name: &[u8]) -> bool {
    facts.is_some_and(|facts| {
        let first = facts.partition_point(|fact| fact.kind < FactKind::Provide);
        facts[first..]
            .iter()
            .take_while(|fact| fact.kind == FactKind::Provide)
            .any(|fact| fact.name == name && fact.value)
    })
}

/// A deferred script observes a default definition that has already run.
pub fn default_provided(facts: Option<&Vec<Defined>>, assignment: bald_script_expr::AssignId) -> bool {
    facts.is_some_and(|facts| {
        let first = facts.partition_point(|fact| !matches!(fact.kind, FactKind::Default { .. }));
        facts[first..].iter().any(|fact| {
            matches!(fact.kind, FactKind::Default { phase: DefaultPhase::After, .. })
                && fact.assignment == Some(assignment)
                && fact.value
        })
    })
}

/// Final default nodes suppress a PROVIDE; an earlier input can activate a
/// before-default node independently of the merged declaration summary.
pub fn provide_used(facts: Option<&Vec<Defined>>, assignment: bald_script_expr::AssignId, selected: bool) -> bool {
    !default_provided(facts, assignment) && (selected || input_provided(facts, assignment))
}
