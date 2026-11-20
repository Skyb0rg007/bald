//! Ordered numeric command definitions in the script program.
use bald_script_expr::Expr;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashSet;

/// Only marked literal writes with complete source coordinates are eligible.
/// Any unmarked script definition, provider or nonliteral write blocks a name.
pub fn numeric_names(sections: &Sections) -> FxHashSet<&[u8]> {
    if sections.lld
        || !sections.inserts.is_empty()
        || sections.match_source_order
        || sections.cli_defined.positions().is_none_or(|positions| positions.len() != sections.commands().len())
    {
        return FxHashSet::default();
    }
    let (mut numeric, mut blocked) = (FxHashSet::default(), FxHashSet::default());
    for (index, command) in sections.commands().iter().enumerate() {
        match command {
            Command::Assign(assignment) if !assignment.is_dot() => {
                let name = assignment.name.as_bytes();
                if sections.cli_defined.is_command(index)
                    && !assignment.provide
                    && !assignment.overlay_boundary
                    && matches!(assignment.expr, Expr::Num(_))
                {
                    numeric.insert(name);
                } else {
                    blocked.insert(name);
                }
            }
            Command::Output(output) => {
                blocked.extend(output.body.iter().filter_map(SecCommand::assign).map(|a| a.name.as_bytes()));
            }
            Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => {}
        }
    }
    numeric.retain(|name| !blocked.contains(name));
    numeric
}
