//! Final explicit command positions and original selected IR references.
use bald_args_elf::LinkArgs;
use bald_input_script::{PositionalProvide, ProvidePhase};
use bald_script_expr::AssignId;
use bald_script_sections::{Command, SecCommand};
use rustc_hash::FxHashSet;

/// A name an expression reads, and the DEFINED predicate guarding the read.
pub type GuardedRead<'a> = (&'a [u8], Option<Box<bald_script_expr::Expr>>);

pub fn explicit(args: &LinkArgs<'_, '_>, positions: &[u32], end: usize, provides: &mut Vec<PositionalProvide>) {
    let Some(script) = args.elf.script.script_sections.as_deref().filter(|s| !s.lld) else {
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

/// Arithmetic and DEFINED tests settle without section placement. Guarded
/// value reads need only the branch whose name is not protected by DEFINED.
pub fn arithmetic_reads(expression: &bald_script_expr::Expr) -> Option<Vec<&[u8]>> {
    if !arithmetic(expression) {
        return None;
    }
    let mut names = Vec::new();
    expression.value_refs(&mut names);
    Some(names)
}

fn arithmetic(expression: &bald_script_expr::Expr) -> bool {
    use bald_script_expr::Expr;
    !expression.any(&|node| {
        !matches!(
            node,
            Expr::Num(_)
                | Expr::Sym(_)
                | Expr::Defined(_)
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
    })
}

/// Preserve DEFINED-only branch predicates until the input boundary's known
/// definitions can choose which value operands are actually read.
pub fn guarded_arithmetic_reads(expression: &bald_script_expr::Expr) -> Option<Vec<GuardedRead<'_>>> {
    if !arithmetic(expression) {
        return None;
    }
    let mut reads = Vec::new();
    expression.conditional_refs(None, &mut reads);
    Some(reads)
}

/// Every evaluated value read must already have a definition; predicate-only
/// tests and branches they exclude do not require the untaken operand.
pub fn arithmetic_ready(
    reads: &[(&[u8], Option<Box<bald_script_expr::Expr>>)],
    defined: &dyn Fn(&[u8]) -> bool,
) -> bool {
    arithmetic_ready_with(reads, defined, &|name| Some(defined(name)))
}

/// Predicate presence can be known without the operand's value being ready.
/// An incomplete DSO-retention fact must not select the wrong branch.
pub fn arithmetic_ready_with(
    reads: &[(&[u8], Option<Box<bald_script_expr::Expr>>)],
    available: &dyn Fn(&[u8]) -> bool,
    defined: &dyn Fn(&[u8]) -> Option<bool>,
) -> bool {
    reads.iter().all(|(name, guard)| {
        let excluded = guard.as_ref().is_some_and(|guard| {
            let certain = std::cell::Cell::new(true);
            let enabled = guard.predicate_value(&|name| {
                defined(name).unwrap_or_else(|| {
                    certain.set(false);
                    false
                })
            });
            certain.get() && !enabled
        });
        excluded || available(name)
    })
}

/// Dynamic selection uses arrival ranks; readiness facts name between-input
/// boundaries. Next eager input, not late members at earlier physical slots,
/// supplies the same frontier without inspecting any input symbols.
pub fn remap_readiness(facts: &mut [bald_script_early::Defined], ranks: &[u32], eager: impl Iterator<Item = usize>) {
    use bald_script_early::FactKind;
    if !facts.iter().any(|fact| fact.kind == FactKind::Assignment && fact.assignment.is_some()) {
        return;
    }
    let end = ranks.iter().copied().max().unwrap_or(0) as usize + 1;
    let mut boundaries = vec![0; ranks.len() + 1];
    for input in eager {
        if let Some(&rank) = ranks.get(input) {
            boundaries[input] = rank as usize;
        }
    }
    let mut next = end;
    for boundary in boundaries.iter_mut().rev() {
        if *boundary != 0 {
            next = *boundary;
        }
        *boundary = next;
    }
    for fact in facts.iter_mut().filter(|fact| fact.kind == FactKind::Assignment && fact.assignment.is_some()) {
        fact.boundary = boundaries.get(fact.boundary).copied().unwrap_or(end);
    }
}
