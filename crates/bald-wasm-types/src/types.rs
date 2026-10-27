//! Recursive type groups are the unit of type identity. References inside a
//! group use relative member indices; references to earlier groups use their
//! already-interned output indices. Never compare object-local indices as types.
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{Reader, blob, uint};
use bald_wasm_rec_types::{Composite, FuncType, SubType, encode_group, read_group};
use bald_wasm_value_types::concrete;
use hashbrown::HashSet;

#[derive(Clone)]
struct Group {
    start: u32,
    members: Vec<SubType>,
    shape: Vec<u8>,
    dependencies: Vec<u32>,
    relocates: bool,
}

impl Group {
    /// Canonical identity: the group's shape plus the canonical indices of
    /// the earlier types it references.
    fn key(&self, ids: &[u32]) -> Vec<u8> {
        let mut key = Vec::new();
        self.write_key(ids, &mut key);
        key
    }

    fn write_key(&self, ids: &[u32], key: &mut Vec<u8>) {
        key.clear();
        blob(key, &self.shape);
        for &dependency in &self.dependencies {
            uint(key, ids[dependency as usize]);
        }
    }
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
        let mut reader = Reader::new(bytes);
        let count = reader.u32()?;
        for _ in 0..count {
            let (members, modern) = read_group(&mut reader)?;
            self.modern |= modern;
            let start = self.positions.len() as u32;
            ensure!(
                self.positions.len() + members.len() <= 1_000_000,
                "too many WebAssembly types"
            );
            for i in 0..members.len() {
                self.positions.push((self.groups.len(), i));
            }
            let mut dependencies = Vec::new();
            let mut relocates = false;
            let shape = encode_group(&members, &mut |index| {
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
            })?;
            self.groups.push(Group {
                start,
                members,
                shape,
                dependencies,
                relocates,
            });
        }
        ensure!(reader.done(), "trailing bytes in type section");
        // Canonical group identity is shared with the output interner. Subtyping
        // compares canonical members, never coincidentally equal local indices.
        if self
            .groups
            .iter()
            .any(|g| g.members.iter().any(|t| t.parent.is_some()))
        {
            let mut ids = Vec::with_capacity(self.len());
            let mut groups = hashbrown::HashMap::new();
            for group in &self.groups {
                let base = *groups.entry(group.key(&ids)).or_insert(ids.len() as u32);
                ids.extend((0..group.members.len() as u32).map(|i| base + i));
            }
            let members: Vec<_> = self.groups.iter().flat_map(|g| &g.members).collect();
            bald_wasm_type_check::check(&members, &ids)?;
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

    pub fn function(&self, index: u32) -> Result<&FuncType> {
        let &(group, member) = self
            .positions
            .get(index as usize)
            .context("invalid function type index")?;
        match &self.groups[group].members[member].composite {
            Composite::Func(ty) => Ok(ty),
            Composite::Struct(_) | Composite::Array(_) => {
                anyhow::bail!("function or tag uses a non-function type")
            }
        }
    }

    pub fn section(&self) -> Result<Vec<u8>> {
        self.shifted_section(0)
    }
    pub fn shifted_section(&self, base: u32) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        uint(&mut bytes, self.groups.len() as u32);
        for group in &self.groups {
            // Without concrete indices the canonical shape is already the
            // emitted encoding, independent of the requested namespace base.
            if !group.relocates {
                bytes.extend_from_slice(&group.shape);
                continue;
            }
            bytes.extend(encode_group(&group.members, &mut |i: u32| {
                i.checked_add(base)
                    .ok_or_else(|| "type index overflow".into())
            })?);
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
        blob(&mut key, signature);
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
        // Reuse duplicate lookup keys; only newly interned groups retain a buffer.
        let mut key = Vec::new();
        let mut map = Vec::with_capacity(input.positions.len());
        for group in &input.groups {
            group.write_key(&map, &mut key);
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
                    encode_group(&group.members, &mut |i| {
                        if i < group.start {
                            Ok(map[i as usize])
                        } else {
                            Ok(base + i - group.start)
                        }
                    })?
                };
                self.values.push(bytes);
                self.table.insert(std::mem::take(&mut key), base);
                map.extend((0..group.members.len() as u32).map(|i| base + i));
            }
        }
        Ok(map)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use bald_wasm_value_types::{read_global, write_global};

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
                    bald_wasm_binary::binary::sint(&mut bytes, index);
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
