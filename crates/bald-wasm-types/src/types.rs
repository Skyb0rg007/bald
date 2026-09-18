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

// Low byte: value opcode. Bit 8: mutability. For ref/ref null the upper bits
// store heaptype + 64. The validator's type limit leaves room for this payload.
pub fn read_value(reader: &mut Reader<'_>) -> Result<u32> {
    let mut parser = wasmparser::BinaryReader::new(&reader.bytes[reader.pos..], 0);
    let value: wasmparser::ValType = parser.read()?;
    if let wasmparser::ValType::Ref(r) = value {
        ensure!(
            !matches!(
                r.heap_type(),
                wasmparser::HeapType::Exact(_)
                    | wasmparser::HeapType::Abstract { shared: true, .. }
                    | wasmparser::HeapType::Abstract {
                        ty: wasmparser::AbstractHeapType::Cont
                            | wasmparser::AbstractHeapType::NoCont,
                        ..
                    }
            ),
            "shared, exact and continuation reference types are unsupported"
        );
    }
    reader.take(parser.original_position() as usize)?;
    let mut bytes = Vec::new();
    wasm_encoder::reencode::RoundtripReencoder
        .val_type(value)?
        .encode(&mut bytes);
    let opcode = bytes[0];
    if matches!(opcode, 0x63 | 0x64) {
        let mut parser = wasmparser::BinaryReader::new(&bytes[1..], 0);
        let heap = parser.read_var_s33()?;
        ensure!((-64..1_000_000).contains(&heap), "invalid heap type index");
        Ok(u32::from(opcode) | (((heap + 64) as u32) << 9))
    } else {
        Ok(u32::from(opcode))
    }
}
pub fn read_global(reader: &mut Reader<'_>) -> Result<u32> {
    let value = read_value(reader)?;
    let mutable = reader.byte()?;
    ensure!(mutable <= 1, "invalid global mutability");
    Ok(value | (u32::from(mutable) << 8))
}
pub fn write_value(out: &mut Vec<u8>, ty: u32) {
    out.push(ty as u8);
    if matches!(ty as u8, 0x63 | 0x64) {
        crate::binary::sint64(out, i64::from(ty >> 9) - 64);
    }
}
pub fn write_global(out: &mut Vec<u8>, ty: u32) {
    write_value(out, ty);
    out.push(((ty >> 8) & 1) as u8);
}
fn concrete(ty: u32) -> Option<u32> {
    (matches!(ty as u8, 0x63 | 0x64) && ty >> 9 >= 64).then(|| (ty >> 9) - 64)
}
pub fn remap_value(ty: u32, map: &[u32]) -> Result<u32> {
    if let Some(index) = concrete(ty) {
        let mapped = *map.get(index as usize).context("invalid heap type index")?;
        Ok((ty & 0x1ff) | ((mapped + 64) << 9))
    } else {
        Ok(ty)
    }
}
pub fn validate_value(ty: u32, count: usize) -> Result<()> {
    ensure!(
        concrete(ty).is_none_or(|index| (index as usize) < count),
        "invalid heap type index"
    );
    Ok(())
}
pub fn same_value(a: u32, at: &InputTypes, b: u32, bt: &InputTypes) -> bool {
    match (concrete(a), concrete(b)) {
        (Some(a_index), Some(b_index)) => {
            a & 0x1ff == b & 0x1ff && at.equivalent(a_index, bt, b_index)
        }
        (None, None) => a == b,
        _ => false,
    }
}

/// GC object code follows the normal object contract: every embedded type
/// index has a padded TYPE_INDEX_LEB relocation. Scanning these objects avoids
/// silently leaving a local/ref.null/cast operand in the input type namespace.
/// Also scan ordinary runtime-segment objects for bulk-memory indices. LLVM
/// objects without runtime segments keep their relocation-only fast path.
#[cfg(test)]
mod tests {
    use super::*;

    fn input(bytes: &[u8]) -> InputTypes {
        let mut types = InputTypes::default();
        types.read(bytes).unwrap();
        types
    }

    #[test]
    fn singleton_rec_group_and_implicit_type_are_identical() {
        let a = input(&[1, 0x60, 0, 0]);
        let b = input(&[1, 0x4e, 1, 0x60, 0, 0]);
        assert!(a.equivalent(0, &b, 0));
        let mut types = Types::default();
        assert_eq!(
            types.intern_input(&a).unwrap(),
            types.intern_input(&b).unwrap()
        );
        assert_eq!(types.intern(&[0x60, 0, 0]).unwrap(), 0);
        assert_eq!(types.values.len(), 1);
    }

    #[test]
    fn recursive_group_indices_are_relative_and_members_are_distinct() {
        let a = input(&[1, 0x4e, 2, 0x5f, 1, 0x63, 1, 0, 0x5f, 1, 0x63, 0, 0]);
        let b = input(&[
            2, 0x60, 0, 0, 0x4e, 2, 0x5f, 1, 0x63, 2, 0, 0x5f, 1, 0x63, 1, 0,
        ]);
        assert!(a.equivalent(0, &b, 1));
        assert!(a.equivalent(1, &b, 2));
        assert!(!a.equivalent(0, &b, 2));
        let mut types = Types::default();
        assert_eq!(types.intern_input(&a).unwrap(), [0, 1]);
        assert_eq!(types.intern_input(&b).unwrap(), [2, 0, 1]);
        assert_eq!(types.values.len(), 2); // groups, not member count
    }

    #[test]
    fn same_local_index_can_name_different_types() {
        let a = input(&[2, 0x5f, 1, 0x7f, 0, 0x60, 0, 1, 0x63, 0]);
        let b = input(&[2, 0x5e, 0x7f, 0, 0x60, 0, 1, 0x63, 0]);
        assert!(!a.equivalent(1, &b, 1));
        let mut types = Types::default();
        types.intern_input(&a).unwrap();
        assert_eq!(types.intern_input(&b).unwrap(), [2, 3]);
    }

    #[test]
    fn typed_global_encoding_preserves_nullability_mutability_and_index() {
        for nullable in [false, true] {
            for mutable in [0, 1] {
                for index in [0, 63, 64, 127, 128, 999_999] {
                    let mut bytes = vec![if nullable { 0x63 } else { 0x64 }];
                    crate::binary::sint(&mut bytes, index);
                    bytes.push(mutable);
                    let packed = read_global(&mut Reader::new(&bytes)).unwrap();
                    let mut output = Vec::new();
                    write_global(&mut output, packed);
                    assert_eq!(output, bytes);
                    assert_eq!(concrete(packed), Some(index as u32));
                }
            }
        }
    }

    #[test]
    fn invalid_subtyping_and_forward_references_are_rejected() {
        for bytes in [
            &[1, 0x5f, 1, 0x63, 1, 0][..],
            &[2, 0x5f, 0, 0x4f, 1, 0, 0x5f, 0], // cannot extend final type
            &[2, 0x50, 0, 0x5f, 1, 0x7f, 0, 0x4f, 1, 0, 0x5f, 1, 0x7e, 0],
        ] {
            assert!(InputTypes::default().read(bytes).is_err());
        }
    }
}
