//! Data-directed graphs reach successful linking paths without wire rejection.

use bald_binary_read::endian::Endian;
use bald_ctf_link::{Input, merge};
use bald_ctf_types::{Binding, CHILD_BIT, Container, Dictionary, Entry, Enumerator, Kind, Label, Member, Type, TypeId};
use bald_ctf_validate::validate;

use crate::native_ctf::{LIMITS, round_trip};

struct Bytes<'a> {
    data: &'a [u8],
    at: usize,
}

impl Bytes<'_> {
    fn next(&mut self) -> u8 {
        let byte = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        byte
    }
    fn reference(&mut self, count: usize) -> TypeId {
        TypeId(u32::from(self.next()) % (count as u32 + 1))
    }
}

/// Generate a bounded independent input. Names are unique inside each unit,
/// while repeated names across units deliberately allow conflicting definitions.
pub fn container(data: &[u8], variant: u8) -> Container {
    let mut bytes = Bytes { data, at: 0 };
    let count = usize::from(bytes.next() % 32) + 1;
    let endian = if bytes.next() & 1 == 0 { Endian::Little } else { Endian::Big };
    let hierarchy = bytes.next().is_multiple_of(3);
    let labels = bytes.next() & 1 != 0;
    let mut dict = Dictionary { endian, ..Dictionary::default() };
    dict.types.push(Type { name: b"int".to_vec(), root: true, kind: Kind::Integer { size: 4, encoding: 0x0100_0020 } });
    for index in 1..count {
        let raw_code = bytes.next();
        let code = raw_code.wrapping_add(if index % 3 == 0 { variant } else { 0 }) % 15;
        let target = bytes.reference(count);
        let root = bytes.next() & 1 != 0;
        let mut name = Vec::new();
        let kind = match code {
            0 => Kind::Unknown,
            1 => {
                name = format!("scalar_{index}").into_bytes();
                Kind::Integer { size: 4, encoding: 0x0100_0020 }
            }
            2 => {
                name = format!("float_{index}").into_bytes();
                Kind::Float { size: 8, encoding: 0x0200_0040 }
            }
            3 => Kind::Pointer(target),
            4 => Kind::Array { element: target, index: TypeId(1), count: u32::from(bytes.next()) },
            5 => {
                let args = (0..bytes.next() % 5).map(|_| TypeId(1 + u32::from(bytes.next()) % count as u32)).collect();
                Kind::Function { returns: target, args, variadic: bytes.next() & 1 != 0 }
            }
            6 | 7 => {
                name = format!("node_{index}").into_bytes();
                // Large declared sizes enlarge metadata fields only; the
                // represented object storage is never allocated by the harness.
                let size = [16, (1 << 29) - 1, 1 << 29, (1 << 29) + 1, 1 << 32][usize::from(raw_code / 15) % 5];
                let members = (0..bytes.next() % 4)
                    .map(|j| Member {
                        name: format!("member_{j}").into_bytes(),
                        ty: bytes.reference(count),
                        offset: if code == 7 {
                            0
                        } else if size >= 1 << 29 && j != 0 {
                            size * 4
                        } else {
                            u64::from(j) * 32
                        },
                    })
                    .collect();
                if code == 6 { Kind::Struct { size, members } } else { Kind::Union { size, members } }
            }
            8 => {
                name = format!("node_{index}").into_bytes();
                let values = (0..bytes.next() % 5)
                    .map(|j| Enumerator {
                        name: format!("E_{index}_{j}").into_bytes(),
                        value: i32::from(bytes.next() as i8),
                    })
                    .collect();
                Kind::Enum { size: 4, values }
            }
            9 => {
                name = format!("node_{index}").into_bytes();
                Kind::Forward { kind: 6 + bytes.next() % 3 }
            }
            10 => {
                name = format!("alias_{index}").into_bytes();
                Kind::Typedef(target)
            }
            11 => Kind::Volatile(target),
            12 => Kind::Const(target),
            13 => Kind::Restrict(target),
            14 => {
                let bits = 1 + u16::from(bytes.next() % 32);
                Kind::Slice { size: 4, base: TypeId(1), offset: u16::from(bytes.next()) % (33 - bits), bits }
            }
            _ => unreachable!(),
        };
        if matches!(kind, Kind::Function { .. }) {
            dict.functions
                .push(Binding { name: format!("function_{index}").into_bytes(), ty: TypeId(index as u32 + 1) });
        } else if bytes.next().is_multiple_of(3) {
            dict.objects.push(Binding { name: format!("object_{index}").into_bytes(), ty: TypeId(index as u32 + 1) });
        }
        dict.types.push(Type { name, root, kind });
    }
    dict.variables.push(Binding { name: b"only_variable".to_vec(), ty: TypeId(count as u32) });
    if labels {
        dict.labels.push(Label { name: b"all_types".to_vec(), last_type: TypeId(count as u32) });
    }
    let mut entries = vec![Entry { name: b".ctf".to_vec(), dictionary: dict }];
    if hierarchy {
        let mut child = entries[0].dictionary.clone();
        child.parent = Some(b".ctf".to_vec());
        child.cu_name = b"child.c".to_vec();
        let local = |id: TypeId| if id.0 == 0 || id.0 % 2 == 1 { id } else { TypeId(id.0 | CHILD_BIT) };
        for ty in &mut child.types {
            ty.kind.map_refs(local);
        }
        for binding in child.objects.iter_mut().chain(&mut child.functions).chain(&mut child.variables) {
            binding.ty = TypeId(binding.ty.0 | CHILD_BIT);
        }
        for label in &mut child.labels {
            label.last_type.0 |= CHILD_BIT;
        }
        entries.push(Entry { name: b"child.c".to_vec(), dictionary: child });
    }
    Container { model: 2, entries }
}

/// Every input reaches IR generation. Valid generated graphs additionally reach
/// one-input, duplicate-input, and distinct/conflicting-input merging contracts.
pub fn exercise(data: &[u8]) -> usize {
    let first = container(data, 0);
    if validate(&first, LIMITS).is_err() {
        return 0;
    }
    let second = container(data, 1);
    let mut completed = 0;
    for other in [None, Some(&first), Some(&second)] {
        if other.is_some_and(|value| validate(value, LIMITS).is_err()) {
            continue;
        }
        let mut inputs = vec![Input { name: b"first.c".to_vec(), container: first.clone() }];
        if let Some(other) = other {
            inputs.push(Input { name: b"second.c".to_vec(), container: other.clone() });
        }
        // At most two units of 32 local types (plus their 32-type parents)
        // stay far below every budget, even with private dependency copies.
        // A rejection here is a bug, rather than an ordinary limit outcome.
        let output = merge(inputs, LIMITS).expect("bounded valid structured graphs must merge");
        validate(&output, LIMITS).expect("successful graph merge must remain valid");
        assert!(round_trip(&output), "small structured graphs must fit the wire budget");
        completed += 1;
    }
    completed
}
