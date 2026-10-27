//! Read the public interface of a shared module without treating its code/data
//! as linkable object chunks. The runtime loader owns those definitions.
use anyhow::{Context, Result, bail, ensure};
use bald_wasm_binary::binary::Reader;
use bald_wasm_sections::Sections;
use std::collections::BTreeMap;
use wasm_encoder::{Encode, reencode::Reencode};
use wasmparser::{BinaryReader, ExternalKind, TypeRef};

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
    pub types: bald_wasm_types::types::InputTypes,
}
fn global_type(ty: wasmparser::GlobalType) -> Result<u32> {
    ensure!(
        !ty.shared,
        "shared globals in library interfaces are unsupported"
    );
    let mut bytes = Vec::new();
    wasm_encoder::reencode::RoundtripReencoder
        .val_type(ty.content_type)?
        .encode(&mut bytes);
    Ok(bald_wasm_value_types::read_value(&mut Reader::new(&bytes))? | (u32::from(ty.mutable) << 8))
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
        let mut types = bald_wasm_types::types::InputTypes::default();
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
            let reader = BinaryReader::new(section.data, section.offset as u64);
            match section.id {
                1 => types.read(section.data)?,
                2 => {
                    let reader = wasmparser::ImportSectionReader::new(reader)?;
                    for import in reader.into_imports() {
                        match import?.ty {
                            TypeRef::Func(ty) => functions.push(ty),
                            TypeRef::Global(ty) => globals.push(global_type(ty)?),
                            TypeRef::Tag(ty) => tags.push(ty.func_type_idx),
                            TypeRef::Memory(ty) => {
                                memories += 1;
                                memory64 |= ty.memory64;
                            }
                            TypeRef::Table(_) => tables += 1,
                            TypeRef::FuncExact(_) => {
                                bail!("unsupported shared-library import type")
                            }
                        }
                    }
                }
                3 => {
                    let reader = wasmparser::FunctionSectionReader::new(reader)?;
                    for ty in reader {
                        functions.push(ty?);
                        defined_functions += 1;
                    }
                }
                6 => {
                    let reader = wasmparser::GlobalSectionReader::new(reader)?;
                    for g in reader {
                        globals.push(global_type(g?.ty)?);
                    }
                }
                13 => {
                    let reader = wasmparser::TagSectionReader::new(reader)?;
                    for t in reader {
                        tags.push(t?.func_type_idx);
                    }
                }
                5 => {
                    let reader = wasmparser::MemorySectionReader::new(reader)?;
                    for m in reader {
                        memory64 |= m?.memory64;
                        memories += 1;
                    }
                }
                4 => {
                    let reader = wasmparser::TableSectionReader::new(reader)?;
                    for table in reader {
                        table?;
                        tables += 1;
                    }
                }
                10 => code_bodies = section.count.unwrap() as usize,
                7 => {
                    let reader = wasmparser::ExportSectionReader::new(reader)?;
                    for e in reader {
                        exports.push(e?);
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
