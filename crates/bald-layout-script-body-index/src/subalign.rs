//! LLD evaluates SUBALIGN while processing commands, before address assignment.
use bald_layout_script_state::{ObjSym, ScriptLayoutInputs};
use bald_script_env::BaseEnv;

struct Commands<'a> {
    inputs: &'a ScriptLayoutInputs<'a>,
    outputs: &'a [bald_layout_merge_types::OutputSection],
}
impl BaseEnv for Commands<'_> {
    fn lld(&self) -> bool {
        true
    }
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        match self.inputs.object_symbols.get(name) {
            Some(ObjSym::Abs(value)) => Some(*value),
            Some(ObjSym::Sec { val, .. } | ObjSym::Common { val, .. }) => Some(*val),
            Some(ObjSym::Undefined(_)) => None,
            Some(_) => Some(0),
            None => self
                .inputs
                .sections
                .effective_assignments()
                .any(|a| a.name.as_bytes() == name)
                .then_some(0),
        }
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        (self.inputs.sections.names().any(|n| n == name)
            || self.outputs.iter().any(|o| o.name.as_ref() == name))
        .then_some((0, 0))
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        self.inputs.page
    }
    fn common_page_size(&self) -> u64 {
        self.inputs.sections.common_page_size()
    }
}

pub fn evaluate(
    expression: &bald_script_expr::Expr,
    inputs: &ScriptLayoutInputs<'_>,
    outputs: &[bald_layout_merge_types::OutputSection],
) -> anyhow::Result<u64> {
    Ok(bald_script_expr::eval(
        expression,
        &Commands { inputs, outputs },
    )?)
}
