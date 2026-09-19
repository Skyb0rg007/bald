//! Recursive type groups are the unit of type identity. References inside a
//! group use relative member indices; references to earlier groups use their
//! already-interned output indices. Never compare object-local indices as types.
use crate::binary::{Reader, uint};
use anyhow::{Context, Result, ensure};
use hashbrown::HashSet;
use wasm_encoder::{Encode, reencode::Reencode};

pub struct Remap<F>(pub F);
impl<F: FnMut(u32) -> Result<u32, String>> Reencode for Remap<F> {
    type Error = String;
    fn type_index(&mut self, index: u32) -> Result<u32, wasm_encoder::reencode::Error<String>> {
        (self.0)(index).map_err(wasm_encoder::reencode::Error::UserError)
    }
}

#[derive(Clone)]
struct Group {
    start: u32,
    members: Vec<wasmparser::SubType>,
    shape: Vec<u8>,
    dependencies: Vec<u32>,
    relocates: bool,
}

fn encode_group(
    group: &[wasmparser::SubType],
    remap: &mut impl Reencode<Error = String>,
) -> Result<Vec<u8>> {
    let members = group
        .iter()
        .cloned()
        .map(|ty| remap.sub_type(ty))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut section = wasm_encoder::TypeSection::new();
    if members.len() == 1 {
        section.ty().subtype(&members[0]);
    } else {
        section.ty().rec(members);
    }
    let mut encoded = Vec::new();
    section.encode(&mut encoded);
    let mut reader = Reader::new(&encoded);
    reader.u32()?; // section byte length
    reader.u32()?; // one group
    Ok(encoded[reader.pos..].to_vec())
}

#[derive(Clone, Default)]
pub struct InputTypes {
    groups: Vec<Group>,
    positions: Vec<(usize, usize)>,
    pub modern: bool,
}
impl InputTypes {
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.positions.len()
    }
    pub fn read(&mut self, bytes: &[u8]) -> Result<()> {
        let mut reader = wasmparser::BinaryReader::new(bytes, 0);
        let count = reader.read_var_u32()?;
        for _ in 0..count {
            let group: wasmparser::RecGroup = reader.read()?;
            self.modern |= group.is_explicit_rec_group();
            let members: Vec<_> = group.into_types().collect();
            let start = self.positions.len() as u32;
            ensure!(
                self.positions.len() + members.len() <= 1_000_000,
                "too many WebAssembly types"
            );
            for (i, ty) in members.iter().enumerate() {
                ensure!(
                    !ty.composite_type.shared
                        && ty.composite_type.descriptor_idx.is_none()
                        && ty.composite_type.describes_idx.is_none()
                        && !matches!(
                            ty.composite_type.inner,
                            wasmparser::CompositeInnerType::Cont(_)
                        ),
                    "shared, descriptor and continuation types are unsupported"
                );
                self.modern |= !ty.is_final || ty.supertype_idx.is_some() || match &ty.composite_type.inner {
                    wasmparser::CompositeInnerType::Func(f) => f.params().iter().chain(f.results()).any(|v|
                        matches!(v, wasmparser::ValType::Ref(r) if *r != wasmparser::RefType::FUNCREF && *r != wasmparser::RefType::EXTERNREF && *r != wasmparser::RefType::EXNREF)),
                    _ => true,
                };
                self.positions.push((self.groups.len(), i));
            }
            let mut dependencies = Vec::new();
            let mut relocates = false;
            let shape = encode_group(
                &members,
                &mut Remap(|index| {
                    relocates = true;
                    if index < start {
                        let slot = dependencies.len() as u32;
                        dependencies.push(index);
                        Ok(slot)
                    } else if index < start + members.len() as u32 {
                        // A key only: never emitted as a module type index.
                        Ok(0x8000_0000 | (index - start))
                    } else {
                        Err(format!(
                            "type index {index} refers outside its recursion group"
                        ))
                    }
                }),
            )?;
            self.groups.push(Group {
                start,
                members,
                shape,
                dependencies,
                relocates,
            });
        }
        ensure!(reader.eof(), "trailing bytes in type section");
        // Check reference kinds and subtype validity even for dead types.
        if self.modern {
            let mut module = b"\0asm\x01\0\0\0".to_vec();
            crate::binary::section(&mut module, 1, &self.section()?);
            wasmparser::Validator::new_with_features(
                wasmparser::WasmFeatures::default() | wasmparser::WasmFeatures::LEGACY_EXCEPTIONS,
            )
            .validate_all(&module)?;
        }
        Ok(())
    }

    pub fn equivalent(&self, index: u32, other: &Self, other_index: u32) -> bool {
        let Some(&(ga, ma)) = self.positions.get(index as usize) else {
            return false;
        };
        let Some(&(gb, mb)) = other.positions.get(other_index as usize) else {
            return false;
        };
        if ma != mb {
            return false;
        }
        if std::ptr::eq(self, other) && index == other_index {
            return true;
        }
        let (a, b) = (&self.groups[ga], &other.groups[gb]);
        if a.dependencies.is_empty() && b.dependencies.is_empty() {
            return a.shape == b.shape;
        }
        let mut pending = vec![(index, other_index)];
        let mut seen = HashSet::new();
        while let Some((a, b)) = pending.pop() {
            let Some(&(ga, ma)) = self.positions.get(a as usize) else {
                return false;
            };
            let Some(&(gb, mb)) = other.positions.get(b as usize) else {
                return false;
            };
            if ma != mb {
                return false;
            }
            if !seen.insert((ga, gb)) {
                continue;
            }
            let (a, b) = (&self.groups[ga], &other.groups[gb]);
            if a.shape != b.shape || a.dependencies.len() != b.dependencies.len() {
                return false;
            }
            pending.extend(
                a.dependencies
                    .iter()
                    .copied()
                    .zip(b.dependencies.iter().copied()),
            );
        }
        true
    }

    pub fn function(&self, index: u32) -> Result<&wasmparser::FuncType> {
        let &(group, member) = self
            .positions
            .get(index as usize)
            .context("invalid function type index")?;
        match &self.groups[group].members[member].composite_type.inner {
            wasmparser::CompositeInnerType::Func(ty) => Ok(ty),
            _ => anyhow::bail!("function or tag uses a non-function type"),
        }
    }

    pub fn section(&self) -> Result<Vec<u8>> {
        self.shifted_section(0)
    }
    pub fn shifted_section(&self, base: u32) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        uint(&mut bytes, self.groups.len() as u32);
        for group in &self.groups {
            bytes.extend(encode_group(
                &group.members,
                &mut Remap(|i: u32| {
                    i.checked_add(base)
                        .ok_or_else(|| "type index overflow".into())
                }),
            )?);
        }
        Ok(bytes)
    }
}

#[derive(Default)]
pub struct Types {
    table: hashbrown::HashMap<Vec<u8>, u32>,
    pub values: Vec<Vec<u8>>,
    count: u32,
}
impl Types {
    pub fn intern(&mut self, signature: &[u8]) -> Result<u32> {
        // Linker-generated types are flat signatures. Use exactly the same
        // key as a dependency-free input group without parsing a tiny module.
        let mut key = Vec::new();
        crate::binary::blob(&mut key, signature);
        if let Some(&index) = self.table.get(&key) {
            return Ok(index);
        }
        ensure!(self.count < 1_000_000, "too many WebAssembly types");
        let index = self.count;
        self.count += 1;
        self.values.push(signature.to_vec());
        self.table.insert(key, index);
        Ok(index)
    }
    pub fn intern_input(&mut self, input: &InputTypes) -> Result<Vec<u32>> {
        let mut map = Vec::with_capacity(input.positions.len());
        for group in &input.groups {
            let mut key = Vec::new();
            crate::binary::blob(&mut key, &group.shape);
            for &dependency in &group.dependencies {
                uint(&mut key, map[dependency as usize]);
            }
            if let Some(&base) = self.table.get(&key) {
                map.extend((0..group.members.len() as u32).map(|i| base + i));
            } else {
                let base = self.count;
                self.count = self
                    .count
                    .checked_add(group.members.len() as u32)
                    .context("too many WebAssembly types")?;
                ensure!(self.count <= 1_000_000, "too many WebAssembly types");
                let bytes = if !group.relocates {
                    group.shape.clone()
                } else {
                    encode_group(
                        &group.members,
                        &mut Remap(|i| {
                            if i < group.start {
                                Ok(map[i as usize])
                            } else {
                                Ok(base + i - group.start)
                            }
                        }),
                    )?
                };
                self.values.push(bytes);
                self.table.insert(key, base);
                map.extend((0..group.members.len() as u32).map(|i| base + i));
            }
        }
        Ok(map)
    }
}

use bald_wasm_value_types::concrete;
use bald_wasm_value_types::read_global;
use bald_wasm_value_types::read_value;
use bald_wasm_value_types::remap_value;
use bald_wasm_value_types::validate_value;
use bald_wasm_value_types::write_global;
use bald_wasm_value_types::write_value;

pub fn same_value(a: u32, at: &InputTypes, b: u32, bt: &InputTypes) -> bool {
    match (concrete(a), concrete(b)) {
        (Some(a_index), Some(b_index)) => {
            a & 0x1ff == b & 0x1ff && at.equivalent(a_index, bt, b_index)
        }
        (None, None) => a == b,
        _ => false,
    }
}
