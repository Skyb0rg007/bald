//! `--defsym` beside a `-T` script's assignment to the same name.
//!
//! Replacing scripts follow command-line order: the later assignment wins.
//! GNU INSERT groups move preceding definitions into the default script; their
//! trailing commands retain argument order. PROVIDE never competes with an explicit definition.

pub mod implicit;
pub mod ordered;

use anyhow::{Context, Result};
use bald_args_state::{DefsymKind, ElfDynamicState};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashSet;

/// Drop the `--defsym`s of names the `-T` script assigns after them, and
/// move those of names it assigns before them into assignments that follow
/// the script's own.
pub fn order_against_script(
    sections: &mut Option<Sections>,
    state: &mut ElfDynamicState,
    relocatable: bool,
    lld: bool,
) -> Result<()> {
    let (Some(before), Some(script)) = (state.defsyms_before_script.take(), sections.as_ref())
    else {
        return Ok(());
    };
    if relocatable {
        return Ok(());
    }
    let assigned: FxHashSet<&[u8]> = (script.symbols().into_iter())
        .filter(|&(_, provide, _)| !provide)
        .map(|(name, ..)| name)
        .collect();
    // Without an explicit order every `--defsym` is a number.
    let order: Vec<(DefsymKind, usize)> = if state.defsym_order.is_empty() {
        (0..state.defsyms.len())
            .map(|index| (DefsymKind::Absolute, index))
            .collect()
    } else {
        state.defsym_order.clone()
    };
    let mut removed: [FxHashSet<usize>; 3] = Default::default();
    let mut assigns = Vec::new();
    let mut preceding = Vec::new();
    for &(kind, index) in &order {
        let (name, expr) = match kind {
            DefsymKind::Absolute => {
                let (name, value) = &state.defsyms[index];
                (name, Expr::Num(*value))
            }
            DefsymKind::Alias => {
                let (name, target) = &state.defsym_aliases[index];
                (name, Expr::Sym(target.clone().into()))
            }
            DefsymKind::Expression => {
                let (name, text) = &state.defsym_exprs[index];
                if !assigned.contains(name.as_bytes()) {
                    continue;
                }
                let expr = bald_script::parse_expression_for(text, lld)
                    .with_context(|| format!("--defsym {name}={text}"))?;
                let expr = bald_args_defsym_lex::command_line(expr, lld);
                (name, expr)
            }
        };
        if !assigned.contains(name.as_bytes()) {
            continue;
        }
        let slot = kind as usize;
        removed[slot].insert(index);
        let assign = Assign {
            wrapped_name: None,
            id: AssignId::from_u32(0),
            name: name.clone().into(),
            expr,
            overlay_boundary: false,
            provide: false,
            hidden: false,
        };
        if index < before[slot]
            || (!lld
                && script
                    .inserts
                    .iter()
                    .any(|insert| !insert.section.is_empty()))
        {
            preceding.push(assign);
        } else {
            assigns.push(assign);
        }
    }
    if removed.iter().all(FxHashSet::is_empty) {
        return Ok(());
    }
    let renumbered = [
        retain_unremoved(&mut state.defsyms, &removed[0]),
        retain_unremoved(&mut state.defsym_aliases, &removed[1]),
        retain_unremoved(&mut state.defsym_exprs, &removed[2]),
    ];
    if !state.defsym_order.is_empty() {
        state.defsym_order = (order.into_iter())
            .filter_map(|(kind, index)| Some((kind, renumbered[kind as usize][index]?)))
            .collect();
    }
    if !preceding.is_empty() {
        prepend_assignments(
            sections.as_mut().expect("the parsed script exists"),
            preceding,
        );
    }
    append_assignments(sections, assigns);
    Ok(())
}

/// Prior definitions are real script inputs, not dead assignments: later
/// expressions and DEFINED must still observe them before overwriting them.
fn prepend_assignments(sections: &mut Sections, preceding: Vec<Assign>) {
    let count = preceding.len();
    for insert in &mut sections.inserts {
        insert.start += count;
        insert.end += count;
    }
    sections.edit_commands(|commands| {
        commands.splice(0..0, preceding.into_iter().map(Command::Assign));
        // Keep assignment identities unique and in the new document order,
        // including assignments within output-section bodies.
        let mut next = 0;
        let mut renumber = |assign: &mut Assign| {
            assign.id = AssignId::from_u32(next);
            next += 1;
        };
        for command in commands {
            match command {
                Command::Assign(assign) => renumber(assign),
                Command::Output(output) => {
                    for command in &mut output.body {
                        if let SecCommand::Assign(assign) = command {
                            renumber(assign);
                        }
                    }
                }
                Command::Discard(_) | Command::Assert(..) => {}
            }
        }
    });
}

/// Remove the `removed` indices of `items`, returning each old index's new one.
fn retain_unremoved<T>(items: &mut Vec<T>, removed: &FxHashSet<usize>) -> Vec<Option<usize>> {
    let mut next = 0;
    let renumbered = (0..items.len())
        .map(|index| {
            (!removed.contains(&index)).then(|| {
                next += 1;
                next - 1
            })
        })
        .collect();
    let mut index = 0;
    items.retain(|_| {
        index += 1;
        !removed.contains(&(index - 1))
    });
    renumbered
}

/// Add assignments outside SECTIONS to the `-T` script, or, without one,
/// to a script of their own that adds to the linker's own layout the way
/// an INSERT script does. Returns whether it made that script. A script of
/// assignments alone runs as one anchorless INSERT, which these join, so
/// they follow its own assignments.
pub fn append_assignments(sections: &mut Option<Sections>, assigns: Vec<Assign>) -> bool {
    if assigns.is_empty() {
        return false;
    }
    let synthetic = sections.is_none();
    let sections = sections.get_or_insert_with(|| {
        // An INSERT anchored to no section: the built-in layout, untouched.
        let insert = bald_script_decls::Insert {
            start: 0,
            after: true,
            section: Default::default(),
            end: 0,
        };
        Sections::from_parsed(Vec::new(), Vec::new(), vec![insert], vec![], vec![], vec![])
    });
    let ids = sections
        .commands()
        .iter()
        .flat_map(|command| match command {
            Command::Assign(assign) => vec![assign.id.get()],
            Command::Output(output) => (output.body.iter())
                .filter_map(|command| match command {
                    SecCommand::Assign(assign) => Some(assign.id.get()),
                    SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
                })
                .collect(),
            Command::Discard(_) | Command::Assert(..) => vec![],
        });
    let first = ids.max().map_or(0, |id| id + 1);
    let len = sections.commands().len();
    sections.edit_commands(|commands| {
        for (id, assign) in (first..).zip(assigns) {
            commands.push(Command::Assign(Assign {
                id: AssignId::from_u32(id),
                ..assign
            }));
        }
    });
    let new_len = sections.commands().len();
    if let [insert] = sections.inserts.as_mut_slice()
        && insert.section.is_empty()
        && insert.end == len
        && len > 0
    {
        insert.end = new_len;
    }
    synthetic
}

/// Preserve native names when implicit -r assignments become constant definitions.
pub fn implicit_constant(
    assign: Assign,
    value: u64,
    defsyms: &mut Vec<(String, u64)>,
    native: &mut Vec<Assign>,
) {
    match String::from_utf8(assign.name.into_bytes()) {
        Ok(name) => {
            defsyms.retain(|(prior, _)| *prior != name);
            defsyms.push((name, value));
        }
        Err(error) => native.push(Assign {
            wrapped_name: None,
            id: assign.id,
            name: error.into_bytes().into(),
            expr: Expr::Num(value),
            overlay_boundary: false,
            provide: false,
            hidden: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{append_assignments, order_against_script};
    use bald_args_state::{DefsymKind, ElfDynamicState};
    use bald_script_expr::Expr;
    use bald_script_sections::Command;

    fn values(sections: &bald_script_sections::Sections) -> Vec<(&[u8], &Expr)> {
        (sections.commands().iter())
            .filter_map(|command| match command {
                Command::Assign(assign) => Some((assign.name.as_bytes(), &assign.expr)),
                Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
            })
            .collect()
    }

    #[test]
    fn the_later_of_defsym_and_script_assignment_wins() {
        let script = "marker = 0x1000; other = 0x10; PROVIDE(kept = 1);";
        let mut sections = bald_script::parse(script).unwrap().sections;
        // --defsym marker=0x2000 --defsym kept=2 -T s.ld --defsym other=alias
        let mut state = ElfDynamicState {
            defsyms: vec![("marker".into(), 0x2000), ("kept".into(), 2)],
            defsym_aliases: vec![("other".into(), "alias".into())],
            defsym_order: vec![
                (DefsymKind::Absolute, 0),
                (DefsymKind::Absolute, 1),
                (DefsymKind::Alias, 0),
            ],
            defsyms_before_script: Some([2, 0, 0]),
            ..ElfDynamicState::default()
        };
        order_against_script(&mut sections, &mut state, false, false).unwrap();
        assert_eq!(state.defsyms, [("kept".to_string(), 2)]);
        assert!(state.defsym_aliases.is_empty());
        assert!(state.defsym_order == [(DefsymKind::Absolute, 0)]);
        let sections = sections.unwrap();
        let alias = Expr::Sym("alias".into());
        assert_eq!(
            values(&sections),
            [
                (b"marker".as_slice(), &Expr::Num(0x2000)),
                (b"marker".as_slice(), &Expr::Num(0x1000)),
                (b"other".as_slice(), &Expr::Num(0x10)),
                (b"kept".as_slice(), &Expr::Num(1)),
                (b"other".as_slice(), &alias)
            ]
        );
        // The appended assignment joins the script's anchorless INSERT.
        assert_eq!(sections.inserts[0].end, sections.commands().len());
    }

    #[test]
    fn conditional_self_assignment_keeps_the_prior_defsym_as_input() {
        let mut sections =
            bald_script::parse("SECTIONS { .text : { *(.text) } } x = DEFINED(x) ? x : 0x900;")
                .unwrap()
                .sections;
        let mut state = ElfDynamicState {
            defsyms: vec![("x".into(), 0x800)],
            defsym_order: vec![(DefsymKind::Absolute, 0)],
            defsyms_before_script: Some([1, 0, 0]),
            ..ElfDynamicState::default()
        };
        order_against_script(&mut sections, &mut state, false, false).unwrap();
        assert!(state.defsyms.is_empty());
        let sections = sections.unwrap();
        let assignments = values(&sections);
        assert_eq!(assignments.len(), 2);
        assert_eq!(assignments[0], (b"x".as_slice(), &Expr::Num(0x800)));
        assert_eq!(assignments[1].0, b"x".as_slice());
        assert_ne!(assignments[1].1, &Expr::Num(0x900));
        assert!(matches!(
            sections.place("input.o", b".text", 6),
            Some(bald_script_sections::Place::Into { name: b".text", .. })
        ));
    }

    #[test]
    fn defsym_only_scripts_keep_running_before_the_layout() {
        let mut sections = None;
        let assign = bald_script_expr::Assign {
            wrapped_name: None,
            id: bald_script_expr::AssignId::from_u32(0),
            name: "x".into(),
            expr: Expr::Num(1),
            overlay_boundary: false,
            provide: false,
            hidden: false,
        };
        assert!(append_assignments(&mut sections, vec![assign]));
        assert_eq!(sections.unwrap().inserts[0].end, 0);
    }
}
