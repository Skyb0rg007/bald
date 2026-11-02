//! Table types and index assignment shared by final and relocatable output.

use crate::object::{Import, Object};
use crate::table_type::{INDIRECT, TableType};
use anyhow::{Result, ensure};
use bald_wasm_binary::Ref;
use hashbrown::HashMap;

pub struct Tables<'a> {
    pub imports: Vec<(Import<'a>, TableType)>,
    pub definitions: Vec<TableType>,
    pub values: HashMap<Ref, u32>,
    pub indirect: Option<u32>,
}
impl<'a> Tables<'a> {
    pub fn layout(
        objects: &[Object<'a>],
        refs: &[Ref],
        type_maps: &[Vec<u32>],
        names: Option<&bald_wasm_import_names::ImportNames<'a>>,
        indirect: Option<(bool, TableType)>,
    ) -> Result<Self> {
        let mut out = Self { imports: vec![], definitions: vec![], values: HashMap::new(), indirect: None };
        if let Some((true, ty)) = &indirect {
            out.imports.push((Import { module: "env", name: INDIRECT, ty: 0 }, ty.clone()));
            out.indirect = Some(0);
        }
        // Table types with element references in the output type namespace.
        let output_type = |r: Ref, index: u32| -> Result<TableType> {
            let mut ty = objects[r.0].table_types[index as usize].clone();
            ty.element = bald_wasm_value_types::remap_value(ty.element, &type_maps[r.0])?;
            Ok(ty)
        };
        let mut imports = HashMap::new();
        let mut symbols = HashMap::<&str, u32>::new();
        for &r in refs {
            let o = &objects[r.0];
            let s = &o.symbols[r.1];
            if s.kind != 5 || !s.undefined() || s.name == INDIRECT {
                continue;
            }
            let mut import = o.tables[s.index as usize].clone();
            if let Some(&(_, _, module, name, _)) = names.and_then(|names| names.get(s.name)) {
                import.module = module;
                import.name = name.unwrap_or(import.name);
            }
            let ty = output_type(r, s.index)?;
            let key = (import.module, import.name, ty.clone());
            let index = if let Some(&index) = symbols.get(s.name) {
                ensure!(out.imports[index as usize].1 == ty, "table import type mismatch for {}", s.name);
                index
            } else if let Some(&index) = imports.get(&key) {
                index
            } else {
                let index = out.imports.len() as u32;
                out.imports.push((import.clone(), ty.clone()));
                imports.insert(key, index);
                index
            };
            symbols.insert(s.name, index);
            out.values.insert(r, index);
        }
        let mut definitions = HashMap::new();
        for &r in refs {
            let o = &objects[r.0];
            let s = &o.symbols[r.1];
            if s.kind != 5 {
                continue;
            }
            if s.name == INDIRECT {
                ensure!(s.undefined(), "reserved indirect function table must not be defined in input");
                if let Some(index) = out.indirect {
                    out.values.insert(r, index);
                }
            } else if !s.undefined() {
                let ty = output_type(r, s.index)?;
                let index = *definitions.entry((r.0, s.index)).or_insert_with(|| {
                    let index = (out.imports.len() + out.definitions.len()) as u32;
                    out.definitions.push(ty);
                    index
                });
                out.values.insert(r, index);
            }
        }
        if let Some((false, ty)) = indirect {
            // Legacy MVP objects pin the function table to index zero.
            // Explicit table symbols permit input tables to come first.
            let legacy = !out.definitions.is_empty()
                && objects
                    .iter()
                    .any(|o| o.tables.iter().any(|t| t.name == INDIRECT) && !o.symbols.iter().any(|s| s.kind == 5));
            let index = out.imports.len() as u32;
            if legacy {
                for value in out.values.values_mut().filter(|value| **value >= index) {
                    *value += 1;
                }
                out.indirect = Some(index);
                out.definitions.insert(0, ty);
            } else {
                out.indirect = Some(index + out.definitions.len() as u32);
                out.definitions.push(ty);
            }
            for &r in refs {
                let s = &objects[r.0].symbols[r.1];
                if s.kind == 5 && s.name == INDIRECT {
                    out.values.insert(r, out.indirect.unwrap());
                }
            }
        }
        Ok(out)
    }
}
