//! Deferred alias dependencies discovered in implicit linker scripts.

use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::Sections;

/// SEGMENT_START consumes the matching -Ttext/-Tdata/-Tbss override.
pub fn section_overrides(script: &Sections, starts: &[(String, u64)]) -> Vec<(String, u64)> {
    if script.lld {
        return starts.to_vec();
    }
    starts
        .iter()
        .filter(|(name, _)| {
            !matches!(name.as_str(), ".text" | ".data" | ".bss")
                || script
                    .refs(|expr, found| {
                        if expr.any(&|e| matches!(e, Expr::SegmentStart(segment, _) if segment == &name[1..])) {
                            found.push(b"".as_slice());
                        }
                    })
                    .is_empty()
        })
        .cloned()
        .collect()
}

/// Promote aliases read by an implicit script, discovered after CLI parsing.
pub fn implicit_assignments(script: Option<&Sections>, aliases: &mut Vec<(String, String)>) -> Vec<Assign> {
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
    let assigned: rustc_hash::FxHashSet<_> = script.symbols().into_iter().map(|(name, ..)| name).collect();
    // One alias cannot have an intermediate dependency. Move its strings into
    // the assignment instead of building traversal tables and cloning them.
    if let [(name, target)] = aliases.as_slice() {
        if !assigned.contains(name.as_bytes())
            && assigned.contains(target.as_bytes())
            && reads.contains(&name.as_bytes())
        {
            let (name, target) = aliases.pop().unwrap();
            return vec![Assign {
                wrapped_name: None,
                id: AssignId::from_u32(0),
                name: name.into(),
                expr: Expr::Sym(target.into()),
                overlay_boundary: false,
                provide: false,
                hidden: false,
            }];
        }
        return Vec::new();
    }
    let by_name: rustc_hash::FxHashMap<_, _> =
        aliases.iter().enumerate().map(|(i, (name, _))| (name.as_bytes(), i)).collect();
    let mut roots =
        reads.into_iter().filter(|name| !assigned.contains(*name)).filter_map(|name| by_name.get(name).copied());
    let Some(first) = roots.next() else {
        return Vec::new();
    };
    // Each alias is visited at most once across all script reads. Visiting
    // marks detect cycles; completed paths cache both successful promotion
    // and unresolved/cyclic tails. Reuse the path allocation between roots.
    // 0: unvisited, 1: visiting, 2: promoted, 3: unresolved.
    let mut states = vec![0u8; aliases.len()];
    let mut path = Vec::new();
    let mut assigns = Vec::new();
    for mut index in std::iter::once(first).chain(roots) {
        let promote = loop {
            match states[index] {
                2 => break true,
                1 | 3 => break false,
                _ => {}
            }
            states[index] = 1;
            path.push(index);
            let target = aliases[index].1.as_bytes();
            if assigned.contains(target) {
                break true;
            }
            let Some(&next) = by_name.get(target) else {
                break false;
            };
            index = next;
        };
        for index in path.drain(..).rev() {
            states[index] = if promote { 2 } else { 3 };
            if promote {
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
    let mut index = 0;
    aliases.retain(|_| {
        let promote = states[index] == 2;
        index += 1;
        !promote
    });
    assigns
}
