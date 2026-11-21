//! Link-aware completion of pre-placement assignment diagnostics.
mod readiness;
use bald_layout_script_state::{ObjSym, PassInputs};
struct Inputs<'a>(&'a PassInputs<'a>);
impl bald_script_early::Inputs for Inputs<'_> {
    fn symbol(&self, name: &[u8], body: bool) -> Option<u64> {
        match *self.0.layout.object_symbols.get(name)? {
            ObjSym::Abs(value) | ObjSym::Undefined(value) => Some(value),
            ObjSym::Sec { val, .. } | ObjSym::Common { val, .. }
                if self.0.layout.sections.lld || body || self.0.relocatable =>
            {
                Some(val)
            }
            ObjSym::Output(_, off) | ObjSym::Merged { off, .. }
                if self.0.layout.sections.lld || body || self.0.relocatable =>
            {
                Some(off)
            }
            ObjSym::Output(..)
            | ObjSym::Merged { .. }
            | ObjSym::Bound(_)
            | ObjSym::Common { .. }
            | ObjSym::Sec { .. }
            | ObjSym::DefinedOnly => None,
        }
    }
    fn defined(&self, name: &[u8]) -> bool {
        self.0
            .layout
            .object_symbols
            .get(name)
            .is_some_and(|symbol| !matches!(symbol, ObjSym::Bound(_) | ObjSym::Undefined(_)))
    }
    fn defined_at(&self, name: &[u8], assignment: &bald_script_expr::Assign) -> bool {
        self.0
            .layout
            .early_defined
            .and_then(|facts| {
                facts
                    .binary_search_by(|fact| {
                        fact.kind
                            .cmp(&bald_script_early::FactKind::Defined)
                            .then_with(|| fact.assignment.cmp(&Some(assignment.id)))
                            .then_with(|| fact.name.as_slice().cmp(name))
                    })
                    .ok()
                    .map(|index| &facts[index])
            })
            .map_or_else(|| self.defined(name), |fact| fact.value)
    }
    fn observed_defined(&self, name: &[u8], id: bald_script_expr::AssignId) -> Option<bool> {
        self.0.layout.sections.lld.then_some(())?;
        bald_script_early::observed_defined(self.0.layout.early_defined?, id, name)
    }
    fn max_page_size(&self) -> u64 {
        self.0.layout.page
    }
    fn common_page_size(&self) -> u64 {
        self.0.layout.sections.common_page_size()
    }
    fn relocatable(&self) -> bool {
        self.0.relocatable
    }
    fn input_section(&self, name: &[u8]) -> Option<(usize, usize)> {
        match *self.0.layout.object_symbols.get(name)? {
            ObjSym::Sec { input, .. } => Some((input.file().index(), input.section().index())),
            ObjSym::Common { sec, .. } | ObjSym::Merged { sec, .. } | ObjSym::Output(sec, _) => {
                Some((usize::MAX, sec.index()))
            }
            ObjSym::Abs(_) | ObjSym::Undefined(_) | ObjSym::Bound(_) | ObjSym::DefinedOnly => None,
        }
    }
}
pub(crate) fn check(inputs: &PassInputs<'_>) -> bald_error::Result<()> {
    if !inputs.layout.sections.check_assignment_arithmetic {
        return Ok(());
    }
    bald_script_early::check(
        inputs.layout.sections,
        inputs.layout.sections.lld,
        &|assignment| !inputs.unused_provide(assignment),
        Some(&Inputs(inputs)),
    )
    .map_err(|error| bald_error::message(bald_error::ErrorKind::MalformedInput, error.to_string()))
}

/// A zero from a forward placement is not its final arithmetic value. The
/// pre-placement check has already enforced the reference's early diagnostics.
/// Only the unresolved first-pass value may defer; a known zero still errors.
pub fn defer(
    expression: &bald_script_expr::Expr,
    env: &bald_layout_script_state::LayoutEnv<'_>,
    error: bald_error::Error,
) -> bald_error::Result<(u64, bald_script_expr::eval::SymbolSection)> {
    let message = error.to_string();
    if env.asserts.is_some()
        && (message.contains("division by zero") || message.contains("modulo by zero"))
        && pending(expression, env, 0)
    {
        let value = if env.assignment.is_none_or(|name| name == b".") { env.dot } else { 0 };
        return Ok((value, bald_script_expr::eval::SymbolSection::Absolute));
    }
    Err(error)
}
fn pending(expression: &bald_script_expr::Expr, env: &bald_layout_script_state::LayoutEnv<'_>, depth: u32) -> bool {
    pending_in(expression, env, depth, &std::cell::RefCell::new(Vec::new()))
}

#[expect(clippy::wildcard_enum_match_arm)]
fn pending_in(
    expression: &bald_script_expr::Expr,
    env: &bald_layout_script_state::LayoutEnv<'_>,
    depth: u32,
    visited: &std::cell::RefCell<Vec<bald_script_expr::AssignId>>,
) -> bool {
    use bald_script_expr::Expr;
    if depth >= 256 {
        return false;
    }
    let section = |index: usize| !env.placed[index] && !env.prev.contains_key(env.outsecs[index].name.as_ref());
    expression.any(&|node| match node {
        Expr::Addr(name) | Expr::LoadAddr(name) | Expr::SizeOf(name) | Expr::AlignOf(name) => {
            !env.prev.contains_key(name.as_bytes())
                && env
                    .outsecs
                    .iter()
                    .enumerate()
                    .any(|(index, output)| output.name.as_ref() == name.as_bytes() && !env.placed[index])
        }
        Expr::Sym(name) => {
            if let Some(
                ObjSym::Sec { sec, .. }
                | ObjSym::Common { sec, .. }
                | ObjSym::Merged { sec, .. }
                | ObjSym::Output(sec, _),
            ) = env.objsyms.get(name.as_bytes())
            {
                return section(sec.index());
            }
            env.sc.effective_assignments().any(|assignment| {
                assignment.name == *name
                    // Each assignment's dependencies need examining only once.
                    // Duplicate self-defaults otherwise expand one another
                    // exponentially despite the recursion-depth safeguard.
                    && !visited.borrow().contains(&assignment.id)
                    && {
                        visited.borrow_mut().push(assignment.id);
                        (!env.syms.contains_key(name.as_bytes())
                        && env.previous.is_none_or(|old| !old.values.contains_key(name.as_bytes())))
                        || pending_in(&assignment.expr, env, depth + 1, visited)
                    }
            })
        }
        _ => false,
    })
}

/// GNU sizing leaves a dot assignment untouched until forward symbols exist.
pub fn pending_dot(expression: &bald_script_expr::Expr, env: &bald_layout_script_state::LayoutEnv<'_>) -> bool {
    !env.sc.lld && env.previous.is_none() && pending(expression, env, 0)
}

/// Check pre-placement arithmetic and definite GNU header unavailability.
pub fn check_pass(
    inputs: &PassInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
    arch: bald_elf_types::Arch,
) -> bald_error::Result<()> {
    check(inputs)?;
    if arch == bald_elf_types::Arch::X86_64 {
        readiness::check(inputs, outputs)?;
    }
    Ok(())
}
