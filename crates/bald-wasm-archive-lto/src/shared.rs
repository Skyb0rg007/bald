//! Preserve a shared definition encountered before a weak regular definition.
use anyhow::Result;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::{Import, Object};

pub fn resolve<'a>(
    objects: &mut Vec<Object<'a>>,
    active: &mut Vec<bool>,
    defs: &mut Definitions<'a>,
) -> Result<()> {
    let mut imports = Vec::new();
    for (oi, object) in objects.iter().enumerate().filter(|(oi, _)| active[*oi]) {
        if object.shared_weak.is_empty() {
            continue;
        }
        let mut proxy = Object {
            name: "<shared definitions>".into(),
            memory64: object.memory64,
            type_info: object.type_info.clone(),
            ..Object::default()
        };
        for &si in &object.shared_weak {
            let symbol = &object.symbols[si];
            if defs.get(symbol.name) != Some(&(oi, si)) || !symbol.weak() {
                continue;
            }
            let mut imported = symbol.clone();
            imported.flags = 0x10 | (symbol.flags & 0x100);
            imported.index = if symbol.kind == 0 {
                let index = proxy.imports.len() as u32;
                proxy.imports.push(Import {
                    module: "env",
                    name: symbol.name,
                    ty: bald_wasm_resolution::link::function_type_index(objects, (oi, si))?,
                });
                index
            } else {
                0
            };
            defs.insert(
                symbol.name,
                (objects.len() + imports.len(), proxy.symbols.len()),
            );
            proxy.symbols.push(imported);
        }
        if !proxy.symbols.is_empty() {
            imports.push(proxy);
        }
    }
    active.resize(active.len() + imports.len(), true);
    objects.extend(imports);
    Ok(())
}
