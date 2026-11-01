//! Index section-body assignments for script evaluation and replay.
pub mod data;
use anyhow::Result;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashMap;

pub type BodyAssignment<'a> = (Option<Vec<u8>>, &'a Expr);

pub fn build<'a>(
    sections: &'a Sections,
    unused: impl Fn(&Assign) -> bool,
) -> Result<FxHashMap<AssignId, BodyAssignment<'a>>> {
    let mut body_assignments = FxHashMap::default();
    for body in sections
        .commands()
        .iter()
        .filter_map(|command| match command {
            Command::Output(output) => Some(&output.body),
            Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
        })
    {
        for command in body {
            let SecCommand::Assign(assignment) = command else {
                continue;
            };
            if unused(assignment) {
                continue;
            }
            let value = (
                (!assignment.is_dot()).then(|| assignment.name.clone().into_bytes()),
                &assignment.expr,
            );
            if body_assignments.insert(assignment.id, value).is_some() {
                return Err(bald_error::internal(format!(
                    "internal error: script assignment ID {:?} occurs twice",
                    assignment.id
                )));
            }
        }
    }
    Ok(body_assignments)
}

pub mod forward;

/// Dense lookup for validated, unique output-section replay plans.
pub fn plan_indices(outputs: impl Iterator<Item = usize>, count: usize) -> Vec<usize> {
    let mut indices = vec![usize::MAX; count];
    for (plan, output) in outputs.enumerate() {
        indices[output] = plan;
    }
    indices
}

/// Index the output plans retained by this layout pass.
pub fn pass_plan_indices(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    count: usize,
) -> Vec<usize> {
    plan_indices(inputs.plans.iter().map(|p| p.out_sec.index()), count)
}

pub mod subalign;
