//! Order independent assignment runs so forward chains settle in one pass.
use bald_graph_components::Visit;
use bald_layout_script_state::Event;
use bald_script_expr::{Assign, Expr};
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashMap;

// Only value arithmetic is independent of document position. DEFINED, dot,
// PROVIDE, section queries and reassignment histories keep their original order.
#[expect(clippy::wildcard_enum_match_arm)]
fn independent(expr: &Expr) -> bool {
    match expr {
        Expr::Num(_) | Expr::Sym(_) => true,
        Expr::Absolute(a) | Expr::Neg(a) | Expr::Not(a) | Expr::LogicalNot(a) | Expr::Log2Ceil(a) => independent(a),
        Expr::Bin(_, a, b) | Expr::Max(a, b) | Expr::Min(a, b) | Expr::Align(Some(a), b) => {
            independent(a) && independent(b)
        }
        Expr::Chain(a, rest) => independent(a) && rest.iter().all(|(_, b)| independent(b)),
        Expr::Cond(a, b, c) => independent(a) && independent(b) && independent(c),
        _ => false,
    }
}

fn assignment<'a>(sections: &'a Sections, event: &Event) -> Option<&'a Assign> {
    match event {
        Event::Command(index) => match &sections.commands()[*index] {
            Command::Assign(a) if !a.is_dot() && !a.provide => Some(a),
            Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
        },
        Event::Section(..) => None,
    }
}

/// Reorder only uninterrupted runs of unique, position-independent assignments.
/// Cycles stay in document order for the existing layout diagnostics and history
/// semantics. No graph is built for scripts without adjacent assignments.
pub fn order(sections: &Sections, events: &mut [Event]) {
    if sections.assignment_dependencies.get() == Some(&false) {
        return;
    }
    if !events.windows(2).any(|pair| {
        let (Some(left), Some(right)) = (assignment(sections, &pair[0]), assignment(sections, &pair[1])) else {
            return false;
        };
        left.name != right.name
    }) {
        return;
    }
    let mut counts: FxHashMap<&[u8], usize> = FxHashMap::default();
    for command in sections.commands().iter() {
        match command {
            Command::Assign(a) => *counts.entry(&a.name).or_default() += 1,
            Command::Output(output) => {
                for item in &output.body {
                    if let SecCommand::Assign(a) = item {
                        *counts.entry(&a.name).or_default() += 1;
                    }
                }
            }
            Command::Discard(_) | Command::Assert(..) => {}
        }
    }
    if !sections.assignment_dependencies.get_or_init(|| {
        let mut refs = Vec::new();
        sections.effective_assignments().any(|assign| {
            if !independent(&assign.expr) {
                return false;
            }
            refs.clear();
            assign.expr.symbol_refs(&mut refs);
            refs.iter().any(|name| counts.contains_key(name))
        })
    }) {
        return;
    }
    let eligible = |event: &Event| {
        assignment(sections, event).filter(|a| {
            // The GNU default script already assigned these names. Their
            // apparent unique definition is a real reassignment in this run.
            !sections.default_overrides(&a.name) && counts[a.name.as_bytes()] == 1 && independent(&a.expr)
        })
    };
    let mut start = 0;
    while start < events.len() {
        if eligible(&events[start]).is_none() {
            start += 1;
            continue;
        }
        let mut end = start + 1;
        while end < events.len() && eligible(&events[end]).is_some() {
            end += 1;
        }
        if end - start > 1 {
            order_run(sections, &mut events[start..end]);
        }
        start = end;
    }
}

fn order_run(sections: &Sections, events: &mut [Event]) {
    let names: FxHashMap<_, _> =
        events.iter().enumerate().map(|(i, event)| (assignment(sections, event).unwrap().name.as_bytes(), i)).collect();
    struct Node {
        edges: std::ops::Range<usize>,
        visit: Visit,
    }
    let mut nodes = Vec::with_capacity(events.len());
    // Keep each node's edges contiguous and reuse the scratch space for its symbol reads.
    let mut edges = Vec::new();
    let mut refs = Vec::new();
    let mut forward = false;
    for (index, event) in events.iter().enumerate() {
        refs.clear();
        assignment(sections, event).unwrap().expr.symbol_refs(&mut refs);
        let start = edges.len();
        edges.extend(refs.iter().filter_map(|name| names.get(name).copied()));
        forward |= edges[start..].iter().any(|&dep| dep >= index);
        nodes.push(Node { edges: start..edges.len(), visit: Visit::Unseen });
    }
    if !forward {
        return;
    }
    let mut result = Vec::with_capacity(events.len());
    let mut stack = Vec::new();
    for root in 0..events.len() {
        if nodes[root].visit != Visit::Unseen {
            continue;
        }
        nodes[root].visit = Visit::OnPath;
        stack.push((root, 0));
        while let Some((index, next)) = stack.last_mut() {
            if let Some(&dep) = edges[nodes[*index].edges.clone()].get(*next) {
                *next += 1;
                match nodes[dep].visit {
                    Visit::OnPath => return,
                    Visit::Unseen => {
                        nodes[dep].visit = Visit::OnPath;
                        stack.push((dep, 0));
                    }
                    Visit::Finished => {}
                }
            } else {
                let index = *index;
                stack.pop();
                nodes[index].visit = Visit::Finished;
                result.push(events[index]);
            }
        }
    }
    events.copy_from_slice(&result);
}

#[cfg(test)]
mod tests {
    use bald_layout_script_state::Event;
    use bald_script_expr::{Assign, AssignId, Expr};
    use bald_script_sections::{Command, Sections};

    #[test]
    fn default_bound_reassignments_do_not_move_before_historical_aliases() {
        for name in ["_end", "_edata", "__bss_start"] {
            for (lld, positional, shared, reordered) in [
                (false, true, false, false),
                (false, false, false, true),
                (false, true, true, true),
                (true, true, false, true),
            ] {
                let commands = [("alias", Expr::Sym(name.into())), (name, Expr::Num(0x5678))]
                    .into_iter()
                    .enumerate()
                    .map(|(id, (name, expr))| {
                        Command::Assign(Assign {
                            wrapped_name: None,
                            id: AssignId::from_u32(id as u32),
                            name: name.into(),
                            expr,
                            provide: false,
                            hidden: false,
                            overlay_boundary: false,
                        })
                    })
                    .collect();
                let mut script = Sections::from_parsed(commands, vec![], vec![], vec![], vec![], vec![]);
                script.lld = lld;
                script.default_precedes = positional;
                script.default_bounds_provided = shared;
                let mut events = [Event::Command(0), Event::Command(1)];
                super::order(&script, &mut events);
                let first = match events[0] {
                    Event::Command(index) => index,
                    Event::Section(..) => unreachable!(),
                };
                assert_eq!(
                    first,
                    usize::from(reordered),
                    "{name}, lld={lld}, positional={positional}, shared={shared}"
                );
            }
        }
    }

    #[test]
    fn a_cycle_keeps_the_whole_assignment_run_in_document_order() {
        let commands = [
            ("first", Expr::Max(Box::new(Expr::Sym("leaf".into())), Box::new(Expr::Sym("a".into())))),
            ("leaf", Expr::Num(1)),
            ("a", Expr::Sym("b".into())),
            ("b", Expr::Sym("a".into())),
        ]
        .into_iter()
        .enumerate()
        .map(|(id, (name, expr))| {
            Command::Assign(Assign {
                wrapped_name: None,
                id: AssignId::from_u32(id as u32),
                name: name.into(),
                expr,
                provide: false,
                hidden: false,
                overlay_boundary: false,
            })
        })
        .collect();
        let script = Sections::from_parsed(commands, vec![], vec![], vec![], vec![], vec![]);
        let mut events = [0, 1, 2, 3].map(Event::Command);
        super::order(&script, &mut events);
        assert!(matches!(events, [Event::Command(0), Event::Command(1), Event::Command(2), Event::Command(3)]));
    }

    #[test]
    fn command_edits_reenable_forward_dependencies_after_an_input_only_run() {
        let commands = [("a", Expr::Sym("input".into())), ("b", Expr::Num(7))]
            .into_iter()
            .enumerate()
            .map(|(id, (name, expr))| {
                Command::Assign(Assign {
                    wrapped_name: None,
                    id: AssignId::from_u32(id as u32),
                    name: name.into(),
                    expr,
                    provide: false,
                    hidden: false,
                    overlay_boundary: false,
                })
            })
            .collect();
        let mut script = Sections::from_parsed(commands, vec![], vec![], vec![], vec![], vec![]);
        let mut events = [Event::Command(0), Event::Command(1)];
        super::order(&script, &mut events);
        assert!(matches!(events, [Event::Command(0), Event::Command(1)]));
        script.edit_commands(|commands| {
            let Command::Assign(assign) = &mut commands[0] else { unreachable!() };
            assign.expr = Expr::Sym("b".into());
        });
        super::order(&script, &mut events);
        assert!(matches!(events, [Event::Command(1), Event::Command(0)]));
    }
}
