//! Byte commands use sequential DEFINED visibility and personality-specific values.
use bald_layout_script_state::LayoutEnv;
use bald_script_early::{Defined, FactKind};
use bald_script_env::Env;
use bald_script_expr::{AssignId, Expr};
use std::cell::RefCell;

pub(crate) fn eval(expression: &Expr, environment: LayoutEnv<'_>) -> bald_error::Result<u64> {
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
    let mut environment = LayoutEnv { defined_at: Some((id, &facts)), ..environment };
    if environment.sc.lld
        && let Some(previous) = environment.previous
    {
        environment.syms = previous.values;
        environment.sym_sections = previous.sections;
    }
    bald_layout_script_output::eval_data_at(expression, &environment)
}

pub(crate) fn evaluate(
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
    if dot && bald_layout_script_early::pending_dot(expression, &environment) {
        return Ok((environment.dot, bald_script_expr::eval::SymbolSection::Absolute));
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
pub fn needs_capture(expr: &Expr, lld: bool, nobits: bool) -> bool {
    if lld && nobits {
        return false;
    }
    expr.any(&|node| matches!(node, Expr::Defined(_)) || !lld && matches!(node, Expr::Sym(_) | Expr::SizeOfHeaders))
}

type Symbols<'a> = (
    &'a rustc_hash::FxHashMap<Vec<u8>, u64>,
    &'a rustc_hash::FxHashMap<Vec<u8>, bald_script_expr::eval::SymbolSection>,
);
type Output<'a> = (&'a [bald_layout_merge_types::OutputSection], &'a [bool]);
type Memory<'a> = (&'a [bald_script_symbol_types::snapshots::Region], &'a bald_layout_script_empty::EmptySections);
type Choices<'a> = (&'a RefCell<Option<Box<bald_script_type_choices::Choices>>>, Option<usize>);
type Evaluation<'a> =
    (&'a Expr, Option<&'a bald_script_expr::Assign>, u64, Option<&'a bald_script_env::SectionRef>, bool);

/// Build the current-pass environment once for assignments and byte commands.
pub fn evaluate_current(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    (expression, assignment, dot, section, data): Evaluation<'_>,
    (symbols, symbol_sections): Symbols<'_>,
    (outsecs, placed): Output<'_>,
    (regions, empty): Memory<'_>,
    effects: &EvaluationEffects,
    (choices, dot_section): Choices<'_>,
) -> anyhow::Result<(u64, bald_script_expr::eval::SymbolSection)> {
    let environment = LayoutEnv {
        relocatable: inputs.relocatable,
        assignment: assignment.map(|a| a.name.as_bytes()),
        defined_at: inputs.definition_facts(assignment.map(|a| a.id)),
        dot_section,
        sc: inputs.layout.sections,
        dot,
        syms: symbols,
        sym_sections: symbol_sections,
        previous: inputs.previous_symbols,
        body: &rustc_hash::FxHashMap::default(),
        asserts: Some(&effects.assertions),
        outsecs,
        placed,
        regions,
        prev: inputs.previous_sections,
        objsyms: inputs.layout.object_symbols,
        relro_end: &effects.relro_end,
        dataseg: &effects.data_segment,
        headers_used: &effects.headers_used,
        prev_relro_len: inputs.previous_relro_len,
        headers_size: inputs.headers_size * u64::from(!inputs.layout.headerless),
        page: inputs.layout.page,
        empty,
    };
    environment.capture_type_choice(choices, assignment.map(|a| a.id), expression);
    evaluate(expression, environment, section, inputs.reuse, assignment.is_some_and(|a| a.is_dot()), data)
}

/// Keep the shared plan unless layout computed a different input alignment.
pub fn subalignment(
    plan: &bald_layout_script_types::ScriptSecPlan,
    alignment: Option<u64>,
) -> std::borrow::Cow<'_, bald_layout_script_types::ScriptSecPlan> {
    if alignment.is_none() || plan.subalign == alignment {
        return std::borrow::Cow::Borrowed(plan);
    }
    let mut adjusted = plan.clone();
    adjusted.subalign = alignment;
    std::borrow::Cow::Owned(adjusted)
}

/// Only self-LMA reads need a provisional LMA before replaying the body.
pub fn needs_lma(output: &bald_script_sections::OutputSection) -> bool {
    output.body.iter().any(|c| {
        let expression = match c {
            bald_script_sections::SecCommand::Assign(a) => &a.expr,
            bald_script_sections::SecCommand::Data(d) => &d.expr,
            bald_script_sections::SecCommand::Input(_) | bald_script_sections::SecCommand::Fill(_) => return false,
        };
        expression.any(&|e| matches!(e, Expr::LoadAddr(name) if name == &output.name))
    })
}
pub type SegmentBounds = (Option<(u64, u64)>, Option<(u64, u64, u64)>);

/// Evaluation effects shared by every environment in one script pass.
#[derive(Default)]
pub struct EvaluationEffects {
    pub relro_end: std::cell::Cell<Option<(u64, u64, u64)>>,
    pub data_segment: std::cell::Cell<Option<(u64, u64)>>,
    pub headers_used: std::cell::Cell<bool>,
    pub assertions: RefCell<Vec<Vec<u8>>>,
}

impl EvaluationEffects {
    pub fn segment_bounds(&self) -> SegmentBounds {
        (self.data_segment.get(), self.relro_end.get())
    }
}

/// MEMORY expressions share the same evaluated header-read effects as commands.
pub fn regions_and_effects(
    inputs: &bald_layout_script_state::ScriptLayoutInputs<'_>,
    outsecs: &[bald_layout_merge_types::OutputSection],
    headers_size: u64,
) -> anyhow::Result<(EvaluationEffects, Vec<bald_script_symbol_types::snapshots::Region>)> {
    let effects = EvaluationEffects::default();
    let headers = &effects.headers_used;
    use bald_layout_script_state::ObjSym;
    let symbols = inputs.object_symbols;
    let values = bald_script_memory::evaluate_runtime(
        inputs.sections,
        inputs.page,
        0,
        headers_size,
        &|name| match symbols.get(name) {
            Some(ObjSym::Abs(v)) => Some(*v),
            Some(
                ObjSym::Sec { sec, off, .. }
                | ObjSym::Common { sec, off, .. }
                | ObjSym::Merged { sec, off, .. }
                | ObjSym::Output(sec, off),
            ) if inputs.sections.lld => Some(outsecs[*sec].addr.wrapping_add(*off)),
            _ => None,
        },
        &|name| symbols.get(name).is_some_and(|s| !matches!(s, ObjSym::Undefined(_))),
        headers,
    )?;
    let regions = inputs
        .sections
        .regions()
        .iter()
        .zip(values)
        .map(|(r, (origin, length))| bald_script_symbol_types::snapshots::Region {
            name: r.name.clone(),
            origin,
            length,
            cursor: origin,
        })
        .collect();
    Ok((effects, regions))
}
