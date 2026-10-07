use crate::definitions::Definitions;
use crate::object::Object;
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::Ref;
pub fn resolve(objects: &[Object], defs: &Definitions<'_>, r: Ref) -> Ref {
    let s = &objects[r.0].symbols[r.1];
    if s.local() {
        r
    } else {
        defs.get(s.name).copied().unwrap_or(r)
    }
}
pub fn function_type_index(objects: &[Object<'_>], r: Ref) -> Result<u32> {
    let o = &objects[r.0];
    let s = &o.symbols[r.1];
    ensure!(s.kind == 0, "{} is not a function", s.name);
    let index = s.index as usize;
    if index < o.imports.len() {
        Ok(o.imports[index].ty)
    } else {
        o.functions
            .get(index - o.imports.len())
            .copied()
            .context("invalid function index")
    }
}
pub fn same_function_type(objects: &[Object<'_>], a: Ref, b: Ref) -> Result<bool> {
    Ok(objects[a.0].type_info.equivalent(
        function_type_index(objects, a)?,
        &objects[b.0].type_info,
        function_type_index(objects, b)?,
    ))
}
