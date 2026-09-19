//! Read the public interface of a shared module without treating its code/data
//! as linkable object chunks. The runtime loader owns those definitions.
use crate::binary::Reader;
use crate::interface::ExternalKind;
use crate::interface::{self, Import};
use anyhow::{Context, Result, bail, ensure};
use bald_wasm_instructions::skip_expression;
use bald_wasm_sections::Sections;
use std::collections::BTreeMap;

pub struct Export {
    pub kind: ExternalKind,
    pub type_index: u32,
    pub ty: u32,
    pub flags: u32,
}
pub struct Library {
    pub name: String,
    pub memory64: bool,
    pub exports: BTreeMap<String, Export>,
    pub types: crate::types::InputTypes,
}
impl Library {
    pub fn parse(path: &std::path::Path, bytes: &[u8]) -> Result<Option<Self>> {
        if !bytes.starts_with(b"\0asm\x01\0\0\0") {
            return Ok(None);
        }
        let mut first = Reader::new(&bytes[8..]);
        if first.done() || first.byte()? != 0 {
            return Ok(None);
        }
        let mut section = Reader::new(first.blob()?);
        if section.name()? != "dylink.0" {
            return Ok(None);
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid shared-library filename")?
            .to_owned();
        let mut types = crate::types::InputTypes::default();
        let mut functions = vec![];
        let mut globals = vec![];
        let mut tags = vec![];
        let mut exports = vec![];
        let mut flags = BTreeMap::new();
        let mut memory64 = false;
        let mut found = false;
        let mut tables = 0usize;
        let mut memories = 0usize;
        let mut defined_functions = 0usize;
        let mut code_bodies = 0usize;
        for section in Sections::new(bytes)? {
            let section = section?;
            ensure!(section.id <= 13, "unsupported shared-library section");
            let mut reader = Reader::new(section.data);
            match section.id {
                1 => types.read(section.data)?,
                2 => interface::imports(&mut reader, |import| {
                    match import {
                        Import::Func(ty) => functions.push(ty),
                        Import::Global(bytes) => {
                            globals.push(bald_wasm_value_types::read_global(&mut Reader::new(bytes))?)
                        }
                        Import::Tag(ty) => tags.push(ty),
                        Import::Memory(wide) => {
                            memories += 1;
                            memory64 |= wide;
                        }
                        Import::Table => tables += 1,
                        Import::Exact => bail!("unsupported shared-library import type"),
                    }
                    Ok(())
                })?,
                3 => {
                    for _ in 0..reader.u32()? {
                        functions.push(reader.u32()?);
                        defined_functions += 1;
                    }
                }
                6 => {
                    for _ in 0..reader.u32()? {
                        globals.push(bald_wasm_value_types::read_global(&mut reader)?);
                        skip_expression(&mut reader)?;
                    }
                }
                13 => {
                    for _ in 0..reader.u32()? {
                        tags.push(interface::tag(&mut reader)?);
                    }
                }
                5 => {
                    for _ in 0..reader.u32()? {
                        memory64 |= interface::memory(&mut reader)?;
                        memories += 1;
                    }
                }
                4 => {
                    for _ in 0..reader.u32()? {
                        interface::table(&mut reader, true)?;
                        tables += 1;
                    }
                }
                10 => code_bodies = section.count.unwrap() as usize,
                7 => {
                    for _ in 0..reader.u32()? {
                        exports.push(interface::Export {
                            name: interface::name(&mut reader)?,
                            kind: ExternalKind::read(&mut reader)?,
                            index: reader.u32()?,
                        });
                    }
                }
                0 if section.custom.is_some_and(|s| s.name == "dylink.0") => {
                    ensure!(!found, "duplicate dylink.0 section");
                    found = true;
                    let mut r = Reader::new(section.custom.unwrap().data);
                    let mut seen = std::collections::BTreeSet::new();
                    while !r.done() {
                        let kind = r.byte()?;
                        ensure!(seen.insert(kind), "duplicate dylink.0 subsection {kind}");
                        let mut sub = Reader::new(r.blob()?);
                        match kind {
                            1 => {
                                for _ in 0..4 {
                                    sub.u32()?;
                                }
                            }
                            2 | 5 => {
                                for _ in 0..sub.u32()? {
                                    sub.name()?;
                                }
                            }
                            3 => {
                                for _ in 0..sub.u32()? {
                                    let name = sub.name()?;
                                    ensure!(
                                        flags.insert(name, sub.u32()?).is_none(),
                                        "duplicate dynamic export metadata"
                                    );
                                }
                            }
                            4 => {
                                for _ in 0..sub.u32()? {
                                    sub.name()?;
                                    sub.name()?;
                                    sub.u32()?;
                                }
                            }
                            _ => continue, // future length-delimited metadata
                        }
                        sub.finish()?;
                    }
                    ensure!(seen.contains(&1), "missing dynamic allocation metadata");
                }
                _ => {}
            }
            if matches!(section.id, 2..=7 | 13) {
                reader.finish()?;
            }
        }
        ensure!(
            defined_functions == code_bodies,
            "shared-library function/code count mismatch"
        );
        for &ty in &functions {
            types
                .function(ty)
                .context("invalid shared-library function type")?;
        }
        for &ty in &tags {
            ensure!(
                types
                    .function(ty)
                    .context("invalid shared-library tag type")?
                    .results()
                    .is_empty(),
                "shared-library tag type must not return values"
            );
        }
        for &ty in &globals {
            bald_wasm_value_types::validate_value(ty, types.len())
                .context("invalid shared-library global type")?;
        }
        let mut export_names = std::collections::BTreeSet::new();
        let mut result = Self {
            name,
            memory64,
            exports: BTreeMap::new(),
            types,
        };
        for export in exports {
            ensure!(
                export_names.insert(export.name),
                "duplicate shared-library export {}",
                export.name
            );
            let mut item = Export {
                kind: export.kind,
                type_index: 0,
                ty: 0,
                flags: flags.get(export.name).copied().unwrap_or(0),
            };
            match export.kind {
                ExternalKind::FuncExact => bail!("exact function exports are unsupported"),
                ExternalKind::Func => {
                    item.type_index = *functions
                        .get(export.index as usize)
                        .context("invalid shared-library function export index")?
                }
                ExternalKind::Global => {
                    item.ty = *globals
                        .get(export.index as usize)
                        .context("invalid shared-library global export index")?
                }
                ExternalKind::Tag => {
                    item.type_index = *tags
                        .get(export.index as usize)
                        .context("invalid shared-library tag export index")?
                }
                ExternalKind::Table => {
                    ensure!(
                        (export.index as usize) < tables,
                        "invalid shared-library table export index"
                    );
                    continue;
                }
                ExternalKind::Memory => {
                    ensure!(
                        (export.index as usize) < memories,
                        "invalid shared-library memory export index"
                    );
                    continue;
                }
            }
            result.exports.insert(export.name.into(), item);
        }
        Ok(Some(result))
    }
}
