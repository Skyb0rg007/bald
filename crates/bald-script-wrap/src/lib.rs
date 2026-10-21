//! `--wrap` in the names a script expression or a `--defsym` alias reads.
//!
//! GNU ld looks every expression symbol up through its wrapped lookup, and
//! ld.lld renames the symbol table entries themselves, so in both a read of
//! `foo` under `--wrap=foo` sees `__wrap_foo` and a read of `__real_foo`
//! sees `foo`. Renaming the reads once, before anything consults them,
//! keeps archive extraction, GC and LTO roots, resolution and layout in
//! agreement. Assigned names keep their spelling: only references move.

use bald_input_script::ImplicitScript;
use bald_script_expr::Expr;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashSet;

/// Rename the symbol reads of `sections` and the targets of `aliases` the
/// way `--wrap` renames an undefined reference.
pub fn rename_references(
    sections: Option<&mut Sections>,
    aliases: &mut [(String, String)],
    wrap: &[String],
) {
    if wrap.is_empty() {
        return;
    }
    let wrapped: FxHashSet<&str> = wrap.iter().map(String::as_str).collect();
    for (_, target) in aliases.iter_mut() {
        rename(&wrapped, target);
    }
    if let Some(sections) = sections {
        rename_sections(&wrapped, sections);
    }
}

/// [`rename_references`] for a script read as an input file, which joins
/// the link after the command line's scripts were renamed.
pub fn rename_implicit(script: &mut ImplicitScript, wrap: &[String]) {
    if wrap.is_empty() {
        return;
    }
    let wrapped: FxHashSet<&str> = wrap.iter().map(String::as_str).collect();
    for assign in &mut script.assignments {
        rename_expr(&wrapped, &mut assign.expr);
    }
    if let Some(sections) = &mut script.sections {
        rename_sections(&wrapped, sections);
    }
}

fn rename_sections(wrapped: &FxHashSet<&str>, sections: &mut Sections) {
    for command in &mut sections.commands {
        match command {
            Command::Assign(assign) => rename_expr(wrapped, &mut assign.expr),
            Command::Assert(expr, _) => rename_expr(wrapped, expr),
            Command::Output(output) => {
                let heads = [
                    &mut output.addr,
                    &mut output.align,
                    &mut output.subalign,
                    &mut output.at,
                ];
                for expr in heads.into_iter().flatten() {
                    rename_expr(wrapped, expr);
                }
                for command in &mut output.body {
                    match command {
                        SecCommand::Assign(assign) => rename_expr(wrapped, &mut assign.expr),
                        SecCommand::Data(data) => rename_expr(wrapped, &mut data.expr),
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) => {}
        }
    }
}

/// `foo` becomes `__wrap_foo` and `__real_foo` becomes `foo`.
fn rename(wrapped: &FxHashSet<&str>, name: &mut String) {
    if wrapped.contains(name.as_str()) {
        name.insert_str(0, "__wrap_");
    } else if let Some(original) = name.strip_prefix("__real_")
        && wrapped.contains(original)
    {
        name.drain(.."__real_".len());
    }
}

fn rename_expr(wrapped: &FxHashSet<&str>, expr: &mut Expr) {
    // An explicit stack: a script's long flat sums nest nowhere, but a
    // deeply parenthesized one must not exhaust the call stack.
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Sym(name) | Expr::Defined(name) => rename(wrapped, name),
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::Absolute(a)
            | Expr::Log2Ceil(a)
            | Expr::SegmentStart(_, a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => pending.push(a),
            Expr::Chain(a, rest) => {
                pending.push(a);
                pending.extend(rest.iter_mut().map(|(_, e)| e));
            }
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => pending.extend([&mut **a, &mut **b]),
            Expr::Cond(c, a, b) => pending.extend([&mut **c, &mut **a, &mut **b]),
            Expr::Align(value, align) => {
                pending.extend(value.as_deref_mut());
                pending.push(align);
            }
            Expr::Num(_)
            | Expr::Dot
            | Expr::Addr(_)
            | Expr::LoadAddr(_)
            | Expr::Origin(_)
            | Expr::Length(_)
            | Expr::SizeOf(_)
            | Expr::AlignOf(_)
            | Expr::SizeOfHeaders
            | Expr::Constant(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rename_references;

    #[test]
    fn wrap_renames_reads_but_not_assigned_names() {
        let script = "foo = 1; a = foo + __real_foo; SECTIONS { .t : { b = DEFINED(foo) ? bar : (foo); LONG(__real_foo) } }";
        let mut sections = bald_script::parse(script).unwrap().sections.unwrap();
        let mut aliases = vec![
            ("x".to_string(), "foo".to_string()),
            ("y".to_string(), "__real_foo".to_string()),
            ("z".to_string(), "__real_bar".to_string()),
        ];
        rename_references(Some(&mut sections), &mut aliases, &["foo".to_string()]);
        let targets: Vec<_> = aliases.iter().map(|(_, target)| target.as_str()).collect();
        assert_eq!(targets, ["__wrap_foo", "foo", "__real_bar"]);
        assert_eq!(
            sections.symbol_refs(),
            [
                "__wrap_foo",
                "foo",
                "__wrap_foo",
                "bar",
                "__wrap_foo",
                "foo"
            ]
        );
        let names: Vec<_> = sections
            .symbols()
            .into_iter()
            .map(|(name, ..)| name)
            .collect();
        assert_eq!(names, ["foo", "a", "b"]);
    }
}
