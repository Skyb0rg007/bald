//! Order independent assignment runs so forward chains settle in one pass.
use bald_layout_script_state::Event;
use bald_script_expr::{Assign, Expr};
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashMap;

// Only value arithmetic is independent of document position. DEFINED, dot,
// PROVIDE, section queries and reassignment histories keep their original order.
fn independent(expr: &Expr) -> bool {
    match expr {
        Expr::Num(_) | Expr::Sym(_) => true,
        Expr::Absolute(a)
        | Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a) => independent(a),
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
        Event::Command(index) => match &sections.commands[*index] {
            Command::Assign(a) if !a.is_dot() && !a.provide => Some(a),
            _ => None,
        },
        _ => None,
    }
}

/// Reorder only uninterrupted runs of unique, position-independent assignments.
/// Cycles stay in document order for the existing layout diagnostics and history
/// semantics. No graph is built for scripts without adjacent assignments.
pub fn order(sections: &Sections, events: &mut [Event]) {
    if !events.windows(2).any(|pair| {
        let (Some(left), Some(right)) = (
            assignment(sections, &pair[0]),
            assignment(sections, &pair[1]),
        ) else {
            return false;
        };
        left.name != right.name
    }) {
        return;
    }
    let mut counts: FxHashMap<&[u8], usize> = FxHashMap::default();
    for command in &sections.commands {
        match command {
            Command::Assign(a) => *counts.entry(&a.name).or_default() += 1,
            Command::Output(output) => {
                for item in &output.body {
                    if let SecCommand::Assign(a) = item {
                        *counts.entry(&a.name).or_default() += 1;
                    }
                }
            }
            _ => {}
        }
    }
    let eligible = |event: &Event| {
        assignment(sections, event)
            .filter(|a| counts[a.name.as_bytes()] == 1 && independent(&a.expr))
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
    let names: FxHashMap<_, _> = events
        .iter()
        .enumerate()
        .map(|(i, event)| (assignment(sections, event).unwrap().name.as_bytes(), i))
        .collect();
    let mut dependencies = Vec::with_capacity(events.len());
    let mut forward = false;
    for (index, event) in events.iter().enumerate() {
        let mut refs = Vec::new();
        assignment(sections, event)
            .unwrap()
            .expr
            .symbol_refs(&mut refs);
        let deps: Vec<usize> = refs
            .into_iter()
            .filter_map(|name| names.get(name).copied())
            .collect();
        forward |= deps.iter().any(|&dep| dep >= index);
        dependencies.push(deps);
    }
    if !forward {
        return;
    }
    let mut state = vec![0u8; events.len()];
    let mut result = Vec::with_capacity(events.len());
    let mut stack = Vec::new();
    for root in 0..events.len() {
        if state[root] != 0 {
            continue;
        }
        state[root] = 1;
        stack.push((root, 0));
        while let Some((index, next)) = stack.last_mut() {
            if let Some(&dep) = dependencies[*index].get(*next) {
                *next += 1;
                if state[dep] == 1 {
                    return;
                }
                if state[dep] == 0 {
                    state[dep] = 1;
                    stack.push((dep, 0));
                }
            } else {
                let index = *index;
                stack.pop();
                state[index] = 2;
                result.push(events[index]);
            }
        }
    }
    events.copy_from_slice(&result);
}
