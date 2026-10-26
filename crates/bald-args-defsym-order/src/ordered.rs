use super::append_assignments;
use anyhow::{Context, Result, bail};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::Sections;

/// Preserve sequential assignments when one name has multiple --defsym values.
/// Ordinary unique definitions keep the direct numeric and alias routes.
pub fn ordered_defsym_assignments(
    sections: &mut Option<Sections>,
    state: &mut bald_args_state::ElfDynamicState,
    relocatable: bool,
    lld: bool,
) -> Result<bool> {
    use bald_args_state::DefsymKind;
    // A `-T` script's own assignment decides some names first.
    super::order_against_script(sections, state, relocatable, lld)?;
    if state.defsym_order.len() <= 1 {
        state.defsym_order.clear();
        return Ok(false);
    }
    let mut seen = rustc_hash::FxHashSet::default();
    seen.reserve(state.defsym_order.len());
    let repeated = state.defsym_order.iter().any(|&(kind, index)| {
        let name = match kind {
            DefsymKind::Absolute => &state.defsyms[index].0,
            DefsymKind::Alias => &state.defsym_aliases[index].0,
            DefsymKind::Expression => &state.defsym_exprs[index].0,
        };
        !seen.insert(name.as_str())
    });
    if !repeated {
        state.defsym_order.clear();
        return Ok(false);
    }
    let mut assigns = Vec::with_capacity(state.defsym_order.len());
    for &(kind, index) in &state.defsym_order {
        let (name, expr) = match kind {
            DefsymKind::Absolute => {
                let (name, value) = &state.defsyms[index];
                (name, Expr::Num(*value))
            }
            DefsymKind::Alias => {
                let (name, target) = &state.defsym_aliases[index];
                (name, Expr::Sym(target.clone().into()))
            }
            DefsymKind::Expression => {
                let (name, text) = &state.defsym_exprs[index];
                let expr = bald_script::parse_expression_for(text, lld)
                    .with_context(|| format!("--defsym {name}={text}"))?;
                if relocatable && !matches!(expr, Expr::Num(_)) {
                    bail!(
                        "--defsym {name}={text}: a -r link takes only an integer or a symbol name"
                    );
                }
                if expr.reads_dot() {
                    bail!(
                        "--defsym {name}={text}: the location counter has no value outside SECTIONS"
                    );
                }
                (name, expr)
            }
        };
        assigns.push(Assign {
            id: AssignId::from_u32(0),
            name: name.clone().into(),
            expr,
            overlay_boundary: false,
            provide: false,
            hidden: false,
        });
    }
    if relocatable && sections.is_none() {
        *sections = Some(Sections::from_parsed(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![],
            vec![],
            vec![],
        ));
    }
    let synthetic = append_assignments(sections, assigns);
    state.defsyms.clear();
    state.defsym_aliases.clear();
    state.defsym_exprs.clear();
    state.defsym_order.clear();
    Ok(synthetic)
}
