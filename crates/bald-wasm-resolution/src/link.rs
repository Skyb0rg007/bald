use crate::definitions::Definitions;
use crate::object::Object;
use anyhow::{Context, Result, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_binary::Ref;
pub fn resolve(objects: &[Object], defs: &Definitions<'_>, r: Ref) -> Ref {
    let s = &objects[r.0].symbols[r.1];
    if s.local() {
        r
    } else {
        defs.get(s.name).copied().unwrap_or(r)
    }
}
pub fn check_data_tls(objects: &[Object<'_>], a: Ref, b: Ref) -> Result<()> {
    let object = &objects[a.0];
    let index = a.1;
    let (a, b) = (&object.symbols[index], &objects[b.0].symbols[b.1]);
    ensure!(
        a.kind != 1
            || (a.flags ^ b.flags) & 0x100 == 0
            || (a.undefined()
                && a.flags & 0x100 == 0
                && b.flags & 0x100 != 0
                && got_only(object, index)),
        "TLS attribute mismatch for {}",
        a.name
    );
    Ok(())
}
/// A plain GOT declaration can bind TLS; it carries no non-TLS address use.
#[cold]
fn got_only(object: &Object<'_>, symbol: usize) -> bool {
    let mut seen = false;
    for chunk in object
        .code
        .iter()
        .chain(&object.data)
        .chain(&object.defined_globals)
        .chain(object.custom.iter().map(|custom| &custom.chunk))
    {
        for relocation in object.relocs(chunk).iter() {
            if relocation.kind != 6 && relocation.index() == symbol {
                if !matches!(relocation.kind, 7 | 13) {
                    return false;
                }
                seen = true;
            }
        }
    }
    seen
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

/// A function's signature as wasm-ld prints it, `(i32, f64) -> i64`: the
/// parameters and only the first result.
pub fn signature_text(objects: &[Object<'_>], r: Ref) -> Result<String> {
    let ty = objects[r.0]
        .type_info
        .function(function_type_index(objects, r)?)?;
    let name = |&value: &u32| match value as u8 {
        0x7f => "i32",
        0x7e => "i64",
        0x7d => "f32",
        0x7c => "f64",
        0x7b => "v128",
        0x70 => "funcref",
        0x6f => "externref",
        0x69 => "exnref",
        _ => "otherref",
    };
    let params: Vec<_> = ty.params().iter().map(name).collect();
    let result = ty.results().first().map_or("void", name);
    Ok(format!("({}) -> {result}", params.join(", ")))
}

/// wasm-ld's "function signature mismatch" report for two symbols of
/// `name`, defined or not, each with its signature and object.
pub fn signature_mismatch(objects: &[Object<'_>], name: &str, a: Ref, b: Ref) -> Result<String> {
    Ok(format!(
        "function signature mismatch: {name}\n>>> defined as {} in {}\n>>> defined as {} in {}",
        signature_text(objects, a)?,
        member(&objects[a.0].name),
        signature_text(objects, b)?,
        member(&objects[b.0].name)
    ))
}
