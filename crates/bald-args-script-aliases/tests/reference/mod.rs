//! Deferred alias dependencies discovered in implicit linker scripts.

use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::Sections;

/// Promote aliases read by an implicit script, discovered after CLI parsing.
pub fn implicit_assignments(
    script: Option<&Sections>,
    aliases: &mut Vec<(String, String)>,
) -> Vec<Assign> {
    if aliases.is_empty() {
        return Vec::new();
    }
    let Some(script) = script else {
        return Vec::new();
    };
    let reads = script.symbol_refs();
    if reads.is_empty() {
        return Vec::new();
    }
    let assigned: rustc_hash::FxHashSet<_> = script
        .symbols()
        .into_iter()
        .map(|(name, ..)| name)
        .collect();
    let by_name: rustc_hash::FxHashMap<_, _> = aliases
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (name.as_bytes(), i))
        .collect();
    let mut needed = rustc_hash::FxHashSet::default();
    let mut assigns = Vec::new();
    for mut name in reads {
        let mut path = Vec::new();
        let mut seen = rustc_hash::FxHashSet::default();
        while !assigned.contains(name) {
            let Some(&index) = by_name.get(name) else {
                break;
            };
            if !seen.insert(index) {
                break;
            }
            path.push(index);
            name = aliases[index].1.as_bytes();
        }
        if assigned.contains(name) {
            for index in path.into_iter().rev() {
                if needed.insert(index) {
                    let (name, target) = &aliases[index];
                    assigns.push(Assign {
                        wrapped_name: None,
                        id: AssignId::from_u32(0),
                        name: name.clone().into(),
                        expr: Expr::Sym(target.clone().into()),
                        overlay_boundary: false,
                        provide: false,
                        hidden: false,
                    });
                }
            }
        }
    }
    let mut index = 0;
    aliases.retain(|_| {
        let promote = needed.contains(&index);
        index += 1;
        !promote
    });
    assigns
}
