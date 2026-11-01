//! `--wrap` in the names a script expression or a `--defsym` alias reads.
//!
//! GNU ld looks every expression symbol up through its wrapped lookup, and
//! ld.lld renames the symbol table entries themselves, so in both a read of
//! `foo` under `--wrap=foo` sees `__wrap_foo` and a read of `__real_foo`
//! sees `foo`. Renaming the reads once, before anything consults them,
//! keeps archive extraction, GC and LTO roots, resolution and layout in
//! agreement. GNU assigned names keep their spelling; LLD redirects them too.

pub mod roots;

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
        sections.edit_commands(|commands| rename_sections(&wrapped, commands, &mut Vec::new()));
    }
}

/// [`rename_references`] for a script read as an input file, which joins
/// the link after the command line's scripts were renamed.
pub fn rename_implicit(script: &mut ImplicitScript, wrap: &[String]) {
    if wrap.is_empty() {
        return;
    }
    let wrapped: FxHashSet<&str> = wrap.iter().map(String::as_str).collect();
    // One stack serves the assignments and the commands, so the walk is
    // inside the edit: the stack's borrows must outlive both.
    let assignments = &mut script.assignments;
    let rename_all = |commands: &mut [Command]| {
        let mut pending = Vec::new();
        for assign in assignments {
            rename_expr(&wrapped, &mut assign.expr, &mut pending);
        }
        rename_sections(&wrapped, commands, &mut pending);
    };
    match &mut script.sections {
        Some(sections) => sections.edit_commands(|commands| rename_all(commands)),
        None => rename_all(&mut []),
    }
}

fn rename_sections<'a>(
    wrapped: &FxHashSet<&str>,
    commands: &'a mut [Command],
    pending: &mut Vec<&'a mut Expr>,
) {
    for command in commands {
        match command {
            Command::Assign(assign) => rename_expr(wrapped, &mut assign.expr, pending),
            Command::Assert(expr, _) => rename_expr(wrapped, expr, pending),
            Command::Output(output) => {
                let heads = [
                    &mut output.addr,
                    &mut output.align,
                    &mut output.subalign,
                    &mut output.at,
                ];
                for expr in heads.into_iter().flatten() {
                    rename_expr(wrapped, expr, pending);
                }
                for command in &mut output.body {
                    match command {
                        SecCommand::Assign(assign) => {
                            rename_expr(wrapped, &mut assign.expr, pending)
                        }
                        SecCommand::Data(data) => rename_expr(wrapped, &mut data.expr, pending),
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) => {}
        }
    }
}

/// LLD redirects assigned names through the same symbol table as reads.
pub fn rename_assignments(
    sections: Option<&mut Sections>,
    aliases: &mut [(String, String)],
    wrap: &[String],
) {
    if wrap.is_empty() {
        return;
    }
    let wrapped = wrap.iter().map(String::as_str).collect();
    for (name, _) in aliases {
        rename(&wrapped, name);
    }
    if let Some(sections) = sections {
        sections.edit_commands(|commands| {
            for command in commands {
                match command {
                    Command::Assign(a) => rename_assignment(&wrapped, a),
                    Command::Output(o) => {
                        for command in &mut o.body {
                            if let SecCommand::Assign(a) = command {
                                rename_assignment(&wrapped, a);
                            }
                        }
                    }
                    Command::Assert(..) | Command::Discard(_) => {}
                }
            }
        });
    }
}

pub fn rename_implicit_assignments(script: &mut ImplicitScript, wrap: &[String]) {
    if wrap.is_empty() {
        return;
    }
    let wrapped = wrap.iter().map(String::as_str).collect();
    for a in &mut script.assignments {
        rename_assignment(&wrapped, a);
    }
    rename_assignments(script.sections.as_mut(), &mut [], wrap);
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

fn rename_assignment(wrapped: &FxHashSet<&str>, a: &mut bald_script_expr::Assign) {
    let Ok(name) = std::str::from_utf8(&a.name) else {
        return;
    };
    let (mapped, real) = if wrapped.contains(name) {
        (format!("__wrap_{name}").into(), false)
    } else if let Some(original) = name.strip_prefix("__real_").filter(|n| wrapped.contains(n)) {
        (original.into(), true)
    } else {
        return;
    };
    let original = std::mem::replace(&mut a.name, mapped);
    a.wrapped_name = Some(Box::new((original, real)));
}

fn rename_name(wrapped: &FxHashSet<&str>, name: &mut bald_script_name::Name) {
    let Ok(text) = std::str::from_utf8(name) else {
        return;
    };
    if wrapped.contains(text) {
        *name = format!("__wrap_{text}").into();
    } else if let Some(original) = text.strip_prefix("__real_")
        && wrapped.contains(original)
    {
        *name = original.into();
    }
}

fn rename_expr<'a>(wrapped: &FxHashSet<&str>, expr: &'a mut Expr, pending: &mut Vec<&'a mut Expr>) {
    // An explicit stack: a script's long flat sums nest nowhere, but a
    // deeply parenthesized one must not exhaust the call stack.
    // Every call drains this stack, retaining its capacity for the next root.
    debug_assert!(pending.is_empty());
    // Follow one child directly. Leaves and unary chains need no stack
    // allocation; only pending siblings use the reusable buffer.
    let mut expr = expr;
    loop {
        match expr {
            Expr::Sym(name) | Expr::Defined(name) => rename_name(wrapped, name),
            Expr::CommandLine(a)
            | Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::Absolute(a)
            | Expr::Log2Ceil(a)
            | Expr::SegmentStart(_, a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => {
                expr = a;
                continue;
            }
            Expr::Chain(a, rest) => {
                pending.push(a);
                pending.extend(rest.iter_mut().map(|(_, e)| e));
            }
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => {
                pending.push(a);
                expr = b;
                continue;
            }
            Expr::Cond(c, a, b) => {
                pending.extend([&mut **c, &mut **a]);
                expr = b;
                continue;
            }
            Expr::Align(value, align) => {
                pending.extend(value.as_deref_mut());
                expr = align;
                continue;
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
        let Some(next) = pending.pop() else {
            break;
        };
        expr = next;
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
                b"__wrap_foo".as_slice(),
                b"foo",
                b"__wrap_foo",
                b"bar",
                b"__wrap_foo",
                b"foo"
            ]
        );
        let names: Vec<_> = sections
            .symbols()
            .into_iter()
            .map(|(name, ..)| name)
            .collect();
        assert_eq!(names, [b"foo".as_slice(), b"a", b"b"]);
    }
}

#[cfg(test)]
mod assignment_tests {
    #[test]
    fn lld_redirects_assignment_names_including_provide_and_hidden() {
        let mut sections = bald_script::parse("foo = 1; PROVIDE(__real_foo = 2); HIDDEN(foo = 3);")
            .unwrap()
            .sections
            .unwrap();
        let mut aliases = vec![("foo".to_string(), "target".to_string())];
        super::rename_assignments(Some(&mut sections), &mut aliases, &["foo".to_string()]);
        assert_eq!(aliases[0].0, "__wrap_foo");
        let names: Vec<_> = sections
            .symbols()
            .into_iter()
            .map(|(name, ..)| name.to_vec())
            .collect();
        assert_eq!(
            names,
            [
                b"__wrap_foo".to_vec(),
                b"foo".to_vec(),
                b"__wrap_foo".to_vec()
            ]
        );
    }
}

/// LLD also redirects numeric command-line assignments.
pub fn rename_value_names(values: &mut [(String, u64)], wrap: &[String]) {
    if wrap.is_empty() {
        return;
    }
    let wrapped = wrap.iter().map(String::as_str).collect();
    for (name, _) in values {
        rename(&wrapped, name);
    }
}

/// Apply the selected personality's assignment and expression mapping.
pub fn rename_implicit_for(script: &mut ImplicitScript, wrap: &[String], lld: bool) {
    if lld {
        rename_implicit_assignments(script, wrap);
    }
    rename_implicit(script, wrap);
}

/// Restore only mapped assignment names whose wrap was absent from the input table.
pub fn restore_assignments(sections: Option<&mut std::sync::Arc<Sections>>, active: &[String]) {
    let Some(sections) = sections else {
        return;
    };
    let active: FxHashSet<_> = active.iter().map(|s| s.as_bytes()).collect();
    let needed = |a: &bald_script_expr::Assign| {
        a.wrapped_name.as_ref().is_some_and(|original| {
            let cause = if original.1 {
                &original.0["__real_".len()..]
            } else {
                original.0.as_bytes()
            };
            !active.contains(cause)
        })
    };
    // Most unused wraps have no assigned name. Preserve the shared script
    // rather than cloning its expression trees just to discover that fact.
    if !sections.commands().iter().any(|c| match c {
        Command::Assign(a) => needed(a),
        Command::Output(o) => o.body.iter().filter_map(SecCommand::assign).any(needed),
        Command::Discard(_) | Command::Assert(..) => false,
    }) {
        return;
    }
    std::sync::Arc::make_mut(sections).edit_commands(|commands| {
        let restore = |a: &mut bald_script_expr::Assign| {
            if needed(a) {
                a.name = a.wrapped_name.take().unwrap().0;
            }
        };
        for c in commands {
            match c {
                Command::Assign(a) => restore(a),
                Command::Output(o) => {
                    for c in &mut o.body {
                        if let SecCommand::Assign(a) = c {
                            restore(a);
                        }
                    }
                }
                Command::Discard(_) | Command::Assert(..) => {}
            }
        }
    });
}

#[cfg(test)]
mod provenance_tests {
    use super::{rename_assignments, restore_assignments};
    use bald_script_sections::Command;
    #[test]
    fn dropped_wrap_restores_only_renamed_definitions() {
        let mut sections = bald_script::parse(
            "foo = 1; __wrap_foo = 2; PROVIDE(bar = 3); SECTIONS { .t : { __real_foo = .; foo = .; } }"
        ).unwrap().sections.unwrap();
        let mut aliases = Vec::new();
        let wrap = vec!["foo".into(), "bar".into()];
        rename_assignments(Some(&mut sections), &mut aliases, &wrap);
        sections.edit_commands(|commands| {
            for c in commands {
                if let Command::Assign(a) = c {
                    a.id = bald_script_expr::AssignId::from_u32(123);
                }
            }
        });
        let mut sections = std::sync::Arc::new(sections);
        restore_assignments(Some(&mut sections), &["bar".into()]);
        let names: Vec<_> = sections
            .symbols()
            .into_iter()
            .map(|(n, ..)| n.to_vec())
            .collect();
        assert_eq!(
            names,
            [
                b"foo".to_vec(),
                b"__wrap_foo".to_vec(),
                b"__wrap_bar".to_vec(),
                b"__real_foo".to_vec(),
                b"foo".to_vec()
            ]
        );
    }
}
