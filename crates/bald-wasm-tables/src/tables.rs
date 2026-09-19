//! Table types and index assignment shared by final and relocatable output.

use bald_wasm_binary::Ref;
use crate::object::Import;
use crate::object::Object;
use anyhow::{Result, ensure};
use hashbrown::HashMap;

use crate::table_type::*;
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
        indirect: Option<(bool, TableType)>,
    ) -> Result<Self> {
        let mut out = Self {
            imports: vec![],
            definitions: vec![],
            values: HashMap::new(),
            indirect: None,
        };
        if let Some((true, ty)) = &indirect {
            out.imports.push((
                Import {
                    module: "env",
                    name: INDIRECT,
                    ty: 0,
                },
                ty.clone(),
            ));
            out.indirect = Some(0);
        }
        let mut imports = HashMap::new();
        for &r in refs {
            let o = &objects[r.0];
            let s = &o.symbols[r.1];
            if s.kind != 5 || !s.undefined() || s.name == INDIRECT {
                continue;
            }
            let import = &o.tables[s.index as usize];
            let mut ty = o.table_types[s.index as usize].clone();
            ty.element = bald_wasm_value_types::remap_value(ty.element, &type_maps[r.0])?;
            let key = (import.module, import.name, ty.clone());
            let index = if let Some(&index) = imports.get(&key) {
                ensure!(
                    out.imports[index as usize].1 == ty,
                    "table import type mismatch for {}",
                    s.name
                );
                index
            } else {
                let index = out.imports.len() as u32;
                out.imports.push((import.clone(), ty.clone()));
                imports.insert(key, index);
                index
            };
            out.values.insert(r, index);
        }
        if let Some((false, ty)) = indirect {
            out.indirect = Some(out.imports.len() as u32);
            out.definitions.push(ty);
        }
        let mut definitions = HashMap::new();
        for &r in refs {
            let o = &objects[r.0];
            let s = &o.symbols[r.1];
            if s.kind != 5 {
                continue;
            }
            if s.name == INDIRECT {
                ensure!(
                    s.undefined(),
                    "reserved indirect function table must not be defined in input"
                );
                if let Some(index) = out.indirect {
                    out.values.insert(r, index);
                }
            } else if !s.undefined() {
                let mut ty = o.table_types[s.index as usize].clone();
                ty.element = bald_wasm_value_types::remap_value(ty.element, &type_maps[r.0])?;
                let index = *definitions.entry((r.0, s.index)).or_insert_with(|| {
                    let index = (out.imports.len() + out.definitions.len()) as u32;
                    out.definitions.push(ty);
                    index
                });
                out.values.insert(r, index);
            }
        }
        Ok(out)
    }
}
