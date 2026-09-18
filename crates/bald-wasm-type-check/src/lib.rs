//! Type-only checks required before merging recursive groups. Concrete type
//! identity comes from the caller's canonical group interner. No body validation.
#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use bald_wasm_rec_types::{Composite, Field, SubType};
use bald_wasm_value_types::concrete;

const NOEXN: i32 = -12;
const NOFUNC: i32 = -13;
const NOEXTERN: i32 = -14;
const NONE: i32 = -15;
const FUNC: i32 = -16;
const EXTERN: i32 = -17;
const ANY: i32 = -18;
const EQ: i32 = -19;
const I31: i32 = -20;
const STRUCT: i32 = -21;
const ARRAY: i32 = -22;
const EXN: i32 = -23;

/// Check decoded types whose reference bounds were checked by the group codec.
pub fn check(types: &[&SubType], ids: &[u32]) -> Result<()> {
    ensure!(
        types.len() == ids.len(),
        "missing canonical type identities"
    );
    let mut depths = Vec::with_capacity(types.len());
    // Establish acyclic, bounded parent chains before following even references
    // to later members of the current recursion group during structural checks.
    for (i, ty) in types.iter().enumerate() {
        let depth = if let Some(parent) = ty.parent {
            ensure!(
                (parent as usize) < i,
                "supertypes must be defined before subtypes"
            );
            ensure!(
                !types[parent as usize].final_,
                "subtype cannot extend a final type"
            );
            depths[parent as usize] + 1u8
        } else {
            0
        };
        ensure!(depth <= 63, "type hierarchy exceeds 63 levels");
        depths.push(depth);
    }
    let context = Context { types, ids };
    for ty in types {
        if let Some(parent) = ty.parent {
            ensure!(
                context.matches(&ty.composite, &types[parent as usize].composite),
                "subtype does not match supertype"
            );
        }
    }
    Ok(())
}
struct Context<'a> {
    types: &'a [&'a SubType],
    ids: &'a [u32],
}
impl Context<'_> {
    fn matches(&self, a: &Composite, b: &Composite) -> bool {
        match (a, b) {
            (Composite::Func(a), Composite::Func(b)) => {
                a.params().len() == b.params().len()
                    && a.results().len() == b.results().len()
                    && a.params()
                        .iter()
                        .zip(b.params())
                        .all(|(&a, &b)| self.value(b, a))
                    && a.results()
                        .iter()
                        .zip(b.results())
                        .all(|(&a, &b)| self.value(a, b))
            }
            (Composite::Struct(a), Composite::Struct(b)) => {
                a.len() >= b.len() && a.iter().zip(b.iter()).all(|(a, b)| self.field(a, b))
            }
            (Composite::Array(a), Composite::Array(b)) => self.field(a, b),
            _ => false,
        }
    }
    fn field(&self, a: &Field, b: &Field) -> bool {
        a.mutable == b.mutable
            && self.value(a.value, b.value)
            && (!a.mutable || self.value(b.value, a.value))
    }
    fn value(&self, a: u32, b: u32) -> bool {
        if a == b {
            return true;
        }
        let reference = |v: u32| matches!(v as u8, 0x63 | 0x64 | 0x69..=0x74);
        if !reference(a) || !reference(b) || (a as u8 != 0x64 && b as u8 == 0x64) {
            return false;
        }
        let heap = |v: u32| {
            if matches!(v as u8, 0x63 | 0x64) {
                (i64::from(v >> 9) - 64) as i32
            } else {
                (v as i32) - 128
            }
        };
        match (concrete(a), concrete(b)) {
            (Some(mut a), Some(b)) => loop {
                if self.ids[a as usize] == self.ids[b as usize] {
                    return true;
                }
                match self.types[a as usize].parent {
                    Some(parent) => a = parent,
                    None => return false,
                }
            },
            (Some(a), None) => matches!(
                (&self.types[a as usize].composite, heap(b)),
                (Composite::Func(_), FUNC)
                    | (Composite::Struct(_), ANY | EQ | STRUCT)
                    | (Composite::Array(_), ANY | EQ | ARRAY)
            ),
            (None, Some(b)) => matches!(
                (heap(a), &self.types[b as usize].composite),
                (NOFUNC, Composite::Func(_)) | (NONE, Composite::Struct(_) | Composite::Array(_))
            ),
            (None, None) => {
                let (a, b) = (heap(a), heap(b));
                a == b
                    || matches!(
                        (a, b),
                        (EQ | I31 | STRUCT | ARRAY | NONE, ANY)
                            | (I31 | STRUCT | ARRAY | NONE, EQ)
                            | (NOEXTERN, EXTERN)
                            | (NOFUNC, FUNC)
                            | (NONE, I31 | STRUCT | ARRAY)
                            | (NOEXN, EXN)
                    )
            }
        }
    }
}
