//! Byte commands use sequential DEFINED visibility and personality-specific values.
use bald_layout_script_state::LayoutEnv;
use bald_script_early::{Defined, FactKind};
use bald_script_env::Env;
use bald_script_expr::{AssignId, Expr};
use std::cell::RefCell;

pub fn eval(expression: &Expr, environment: LayoutEnv<'_>) -> bald_error::Result<u64> {
    let facts = RefCell::new(Vec::new());
    let id = AssignId::from_u32(0);
    expression.any(&|node| {
        if let Expr::Defined(name) = node {
            facts.borrow_mut().push(Defined {
                kind: FactKind::Defined,
                boundary: 0,
                assignment: Some(id),
                name: name.as_bytes().to_vec(),
                value: environment.defined(name.as_bytes()),
            });
        }
        false
    });
    let mut facts = facts.into_inner();
    facts.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    facts.dedup_by(|a, b| a.name == b.name);
    let mut environment = LayoutEnv {
        defined_at: Some((id, &facts)),
        ..environment
    };
    if environment.sc.lld
        && let Some(previous) = environment.previous
    {
        environment.syms = previous.values;
        environment.sym_sections = previous.sections;
    }
    bald_layout_script_output::eval_data_at(expression, &environment)
}

pub fn evaluate(
    expression: &Expr,
    environment: LayoutEnv<'_>,
    section: Option<&bald_script_env::SectionRef>,
    reuse: Option<&bald_relink_reuse::Session>,
    dot: bool,
    data: bool,
) -> anyhow::Result<(u64, bald_script_expr::eval::SymbolSection)> {
    if data {
        return eval(expression, environment)
            .map(|value| (value, bald_script_expr::eval::SymbolSection::Absolute))
            .map_err(Into::into);
    }
    bald_script_eval_reuse::eval_assignment(expression, &environment, section, reuse, dot)
        .or_else(|error| bald_layout_script_early::defer(expression, &environment, error))
        .map_err(|message| anyhow::anyhow!("linker script: {message}"))
}

pub fn implicit_region(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    regions: &[bald_script_symbol_types::snapshots::Region],
    output: &bald_layout_merge_types::OutputSection,
    eligible: bool,
) -> anyhow::Result<Option<usize>> {
    if inputs.relocatable && inputs.lld {
        return Ok(None);
    }
    bald_layout_script_regions::implicit_region(inputs.layout.sections, regions, output, eligible)
}

/// Constants and section-address queries retain the final emission fast path.
pub fn needs_capture(expr: &Expr, lld: bool) -> bool {
    expr.any(&|node| matches!(node, Expr::Defined(_)) || !lld && matches!(node, Expr::Sym(_)))
}
