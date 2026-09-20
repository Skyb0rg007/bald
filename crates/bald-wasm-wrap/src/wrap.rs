//! Redirect symbol references while retaining an independently resolvable alias
//! for the original body. Partial output writes that alias under its original
//! name, so later objects still see the unwrapped definition.
use crate::{Options, link::function_type_index, object::Object};
use anyhow::{Result, ensure};
use bald_wasm_binary::binary::{blob, section, uint};
use hashbrown::HashSet;

pub fn needed(
    opts: &Options,
    objects: &[Object],
    active: &[bool],
    lto: &crate::lto::Lto,
    names: &mut crate::names::Names<'_>,
    needed: &mut HashSet<usize>,
) {
    for name in &opts.wrap {
        let real = format!("__real_{name}");
        if needed.remove(&names.intern(&real)) {
            needed.insert(names.intern(name));
        }
        if needed.contains(&names.intern(name))
            || lto.has_symbol(name)
            || objects
                .iter()
                .enumerate()
                .any(|(i, o)| active[i] && o.symbols.iter().any(|s| !s.local() && s.name == *name))
        {
            needed.insert(names.intern(&format!("__wrap_{name}")));
        }
    }
}

pub fn output_name<'a>(opts: &Options, name: &'a str) -> &'a str {
    name.strip_prefix("__real_")
        .filter(|n| opts.wrap.contains(*n))
        .unwrap_or(name)
}
pub fn export_name(opts: &Options, name: &str) -> String {
    if opts.wrap.contains(name) {
        format!("__wrap_{name}")
    } else {
        output_name(opts, name).into()
    }
}

pub fn apply<'a>(
    opts: &Options,
    objects: &mut Vec<Object<'a>>,
    active: &mut Vec<bool>,
    defs: &mut bald_wasm_definitions::definitions::Definitions<'a>,
    storage: &'a bald_input_storage::LinkStorage,
) -> Result<()> {
    for name in &opts.wrap {
        let original = defs.get(name.as_str()).copied().or_else(|| {
            objects
                .iter()
                .enumerate()
                .filter(|(i, _)| active[*i])
                .find_map(|(oi, o)| {
                    o.symbols
                        .iter()
                        .position(|s| !s.local() && s.name == *name)
                        .map(|si| (oi, si))
                })
        });
        let Some(original) = original else { continue };
        ensure!(
            objects[original.0].symbols[original.1].kind == 0,
            "--wrap requires a function symbol: {name}"
        );
        let real = format!("__real_{name}");
        let wrapper = format!("__wrap_{name}");
        let target = defs.get(wrapper.as_str()).copied().or_else(|| {
            objects
                .iter()
                .enumerate()
                .filter(|(i, _)| active[*i])
                .find_map(|(oi, o)| {
                    o.symbols
                        .iter()
                        .position(|s| !s.local() && s.name == wrapper)
                        .map(|si| (oi, si))
                })
        });
        let target = if let Some(target) = target {
            target
        } else {
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            let mut p = objects[original.0].type_info.section()?;
            section(&mut bytes, 1, &p);
            p.clear();
            uint(&mut p, 2);
            name_write(&mut p, "env");
            name_write(&mut p, &wrapper);
            p.push(0);
            uint(&mut p, function_type_index(objects, original)?);
            name_write(&mut p, "env");
            name_write(&mut p, "__linear_memory");
            p.push(2);
            uint(&mut p, if objects[original.0].memory64 { 4 } else { 0 });
            uint(&mut p, 0);
            section(&mut bytes, 2, &p);
            p.clear();
            name_write(&mut p, "linking");
            p.extend([2, 8]);
            let symbols = vec![1, 0, 0x10, 0];
            blob(&mut p, &symbols);
            section(&mut bytes, 0, &p);
            let index = objects.len();
            objects.push(crate::parse::parse(
                format!("<wrapper for {name}>"),
                storage.retain(bytes),
            )?);
            active.push(true);
            (index, 0)
        };
        ensure!(
            objects[target.0].symbols[target.1].kind == 0,
            "wrapper is not a function: {wrapper}"
        );
        let real = storage.retain(real).as_str();
        let wrapper = storage.retain(wrapper).as_str();
        let mut alias = objects[original.0].symbols[original.1].clone();
        alias.name = real;
        let alias_ref = (original.0, objects[original.0].symbols.len());
        objects[original.0].initializer_symbols.take();
        objects[original.0].symbols.push(alias);
        for (i, object) in objects.iter_mut().enumerate() {
            if !active[i] {
                continue;
            }
            for s in &mut object.symbols {
                if !s.local() && s.name == *name {
                    s.name = wrapper;
                }
            }
        }
        defs.insert(real, alias_ref);
        defs.insert(wrapper, target);
        defs.insert(storage.retain(name.clone()), target);
    }
    Ok(())
}
// Keep the symbol variable's natural name without shadowing the binary writer.
use bald_wasm_binary::binary::name as name_write;
