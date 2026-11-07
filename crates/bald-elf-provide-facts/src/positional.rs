//! Final explicit command positions and original selected IR references.
use bald_args_elf::LinkArgs;
use bald_input_script::{PositionalProvide, ProvidePhase};
use bald_script_expr::AssignId;
use bald_script_sections::{Command, SecCommand};
use rustc_hash::FxHashSet;

pub fn explicit(args: &LinkArgs<'_, '_>, positions: &[u32], end: usize, provides: &mut Vec<PositionalProvide>) {
    let Some(script) = args
        .elf
        .script
        .script_sections
        .as_deref()
        .filter(|s| !s.lld && s.insert().is_some_and(|insert| !insert.section.is_empty()))
    else {
        return;
    };
    let Some(commands) = script.cli_defined.positions() else {
        return;
    };
    let known: FxHashSet<_> = provides.iter().map(|p| p.assignment).collect();
    for (command, &at) in script.commands().iter().zip(commands) {
        let (top, body): (Option<_>, &[_]) = match command {
            Command::Assign(assign) => (Some(assign), &[]),
            Command::Output(output) => (None, &output.body),
            Command::Assert(..) | Command::Discard(_) => continue,
        };
        for assign in top
            .into_iter()
            .chain(body.iter().filter_map(|item| match item {
                SecCommand::Assign(assign) => Some(assign),
                SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
            }))
            .filter(|a| a.provide && !known.contains(&a.id))
        {
            provides.push(PositionalProvide {
                name: assign.name.as_bytes().to_vec(),
                assignment: assign.id,
                position: positions.get(at).map_or(end, |&at| at as usize),
                phase: ProvidePhase::BeforeDefault,
            });
        }
    }
}

pub fn ir_references(provides: &[PositionalProvide], symbols: &[(Vec<u8>, usize, bool)]) -> FxHashSet<AssignId> {
    if symbols.is_empty() {
        return FxHashSet::default();
    }
    provides
        .iter()
        .filter(|provider| {
            let matches = |symbol: &&(Vec<u8>, usize, bool)| symbol.0 == provider.name && symbol.1 < provider.position;
            symbols.iter().filter(matches).any(|symbol| symbol.2)
                && !symbols.iter().filter(matches).any(|symbol| !symbol.2)
        })
        .map(|provider| provider.assignment)
        .collect()
}

/// Operand availability is provable without layout only for plain arithmetic.
pub fn arithmetic_reads(expression: &bald_script_expr::Expr) -> Option<Vec<&[u8]>> {
    use bald_script_expr::Expr;
    if expression.any(&|node| {
        !matches!(
            node,
            Expr::Num(_)
                | Expr::Sym(_)
                | Expr::Neg(_)
                | Expr::Not(_)
                | Expr::LogicalNot(_)
                | Expr::Absolute(_)
                | Expr::Bin(..)
                | Expr::Chain(..)
                | Expr::Max(..)
                | Expr::Min(..)
                | Expr::Cond(..)
                | Expr::Log2Ceil(_)
                | Expr::CommandLine(_)
                | Expr::Align(Some(_), _)
        )
    }) {
        return None;
    }
    let mut names = Vec::new();
    expression.value_refs(&mut names);
    Some(names)
}
