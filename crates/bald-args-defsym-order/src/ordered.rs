use super::append_assignments;
use anyhow::Result;
use bald_script_expr::{Assign, AssignId};
use bald_script_sections::Sections;

/// Preserve sequential assignments when one name has multiple --defsym values.
/// Ordinary unique definitions keep the direct numeric and alias routes.
pub fn ordered_defsym_assignments(
    sections: &mut Option<Sections>,
    state: &mut bald_args_state::ElfDynamicState,
    relocatable: bool,
    lld: bool,
) -> Result<bool> {
    // A `-T` script's own assignment decides some names first.
    super::order_against_script(sections, state, relocatable, lld)?;
    if state.defsym_order.len() <= 1 {
        state.defsym_order.clear();
        return Ok(false);
    }
    let mut seen = rustc_hash::FxHashSet::default();
    seen.reserve(state.defsym_order.len());
    let repeated =
        state.defsym_order.iter().any(|&(kind, index)| !seen.insert(super::defsym_name(state, kind, index).as_str()));
    if !repeated {
        state.defsym_order.clear();
        return Ok(false);
    }
    let mut assigns = Vec::with_capacity(state.defsym_order.len());
    for &(kind, index) in &state.defsym_order {
        let (name, expr) = super::defsym(state, kind, index, lld)?;
        assigns.push(Assign {
            wrapped_name: None,
            id: AssignId::from_u32(0),
            name: name.clone().into(),
            expr,
            overlay_boundary: false,
            provide: false,
            hidden: false,
        });
    }
    if relocatable && sections.is_none() {
        *sections = Some(Sections::from_parsed(Vec::new(), Vec::new(), Vec::new(), vec![], vec![], vec![]));
    }
    let synthetic = append_assignments(sections, assigns);
    state.defsyms.clear();
    state.defsym_aliases.clear();
    state.defsym_exprs.clear();
    state.defsym_order.clear();
    Ok(synthetic)
}
