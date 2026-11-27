//! LLVM's signature variants are resolved in encounter order. Weak/strong
//! replacement is evaluated against the primary variant, while recovery chooses
//! the first defined variant. This differs from ordinary same-type resolution.

use crate::link::same_function_type;
use crate::object::Object;
use anyhow::Result;
use bald_input_archive::display_name as member;
use bald_wasm_binary::Ref;
use hashbrown::HashMap;
use std::collections::BTreeMap;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Resolution {
    pub selected: Ref,
    /// The references to each other variant, after the symbol that stands
    /// for it in wasm-ld's warning: its definition, else the declaration
    /// that made it.
    pub stubs: Vec<(Ref, Vec<Ref>)>,
    pub primary_loses: bool,
}
struct Variant {
    ty: Ref,
    binding: Binding,
    refs: Vec<Ref>,
}
/// What fixes a variant's type: nothing yet, a direct call, or a definition.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    Declared,
    Called,
    Defined(Ref),
}
impl Binding {
    fn definition(self) -> Option<Ref> {
        match self {
            Self::Defined(r) => Some(r),
            Self::Declared | Self::Called => None,
        }
    }
}
fn replace(
    objects: &[Object],
    existing: Option<Ref>,
    new: Ref,
    opts: &crate::Options,
    warnings: &mut Vec<String>,
) -> Result<bool> {
    let Some(old) = existing else { return Ok(true) };
    let old_symbol = &objects[old.0].symbols[old.1];
    let new_symbol = &objects[new.0].symbols[new.1];
    if new_symbol.weak() {
        return Ok(false);
    }
    if old_symbol.weak() {
        return Ok(true);
    }
    if opts.allow_multiple_definition {
        return Ok(false);
    }
    let message = format!(
        "duplicate symbol {} in {} and {}",
        new_symbol.name,
        member(&objects[old.0].name),
        member(&objects[new.0].name)
    );
    if !opts.no_inhibit_exec {
        return Err(bald_error::resolution(message));
    }
    warnings.push(message);
    Ok(true)
}

pub fn analyze(
    objects: &[Object],
    active: &[bool],
    opts: &crate::Options,
    warnings: &mut Vec<String>,
    first: &[Ref],
) -> Result<BTreeMap<String, Resolution>> {
    let mut first_definitions = HashMap::new();
    let mut candidates = hashbrown::HashSet::new();
    for (oi, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o.symbols.iter().enumerate() {
            if s.kind == 0 && !s.local() && !s.undefined() && !o.discarded(s) {
                let first = *first_definitions.entry(s.name).or_insert((oi, si));
                if first != (oi, si) && !same_function_type(objects, first, (oi, si))? {
                    candidates.insert(s.name);
                }
            }
        }
    }
    let mut result = BTreeMap::new();
    if candidates.is_empty() {
        return Ok(result);
    }
    let mut groups: BTreeMap<&str, Vec<Ref>> = BTreeMap::new();
    for (oi, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o.symbols.iter().enumerate() {
            if s.kind == 0 && !s.local() && !o.discarded(s) && candidates.contains(s.name) {
                groups.entry(s.name).or_default().push((oi, si));
            }
        }
    }
    // wasm-ld meets a definition in an object before those in the members
    // that object goes on to extract, though they are listed first.
    for &r in first {
        if let Some(refs) = groups.get_mut(objects[r.0].symbols[r.1].name)
            && let Some(at) = refs.iter().position(|&d| d == r)
            && let Some(to) = (refs.iter()).position(|d| !objects[d.0].symbols[d.1].undefined())
            && to < at
        {
            refs.remove(at);
            refs.insert(to, r);
        }
    }
    for (name, refs) in groups {
        let mut variants: Vec<Variant> = Vec::new();
        let mut primary = 0;
        for r in refs {
            let symbol = &objects[r.0].symbols[r.1];
            let ty = r;
            let direct = objects[r.0].is_called_directly(r.1);
            if variants.is_empty() {
                variants.push(Variant {
                    ty,
                    binding: if !symbol.undefined() {
                        Binding::Defined(r)
                    } else if direct {
                        Binding::Called
                    } else {
                        Binding::Declared
                    },
                    refs: vec![r],
                });
                continue;
            }
            let p = &variants[primary];
            if symbol.undefined() {
                let mut target = primary;
                if direct && !same_function_type(objects, p.ty, ty)? {
                    if p.binding == Binding::Declared {
                        variants[primary].ty = ty;
                    } else if let Some(index) =
                        variants.iter().position(|v| same_function_type(objects, v.ty, ty).unwrap_or(false))
                    {
                        target = index;
                    } else {
                        target = variants.len();
                        variants.push(Variant { ty, binding: Binding::Called, refs: vec![] });
                    }
                }
                if direct && variants[primary].binding == Binding::Declared {
                    variants[primary].binding = Binding::Called;
                }
                variants[target].refs.push(r);
            } else {
                let mismatch = p.binding != Binding::Declared && !same_function_type(objects, p.ty, ty)?;
                let mut target = primary;
                if mismatch {
                    if let Some(index) =
                        variants.iter().position(|v| same_function_type(objects, v.ty, ty).unwrap_or(false))
                    {
                        target = index;
                        if replace(objects, variants[primary].binding.definition(), r, opts, warnings)? {
                            variants[target].binding = Binding::Defined(r);
                        }
                    } else {
                        target = variants.len();
                        variants.push(Variant { ty, binding: Binding::Defined(r), refs: vec![] });
                    }
                    primary = target;
                } else if replace(objects, p.binding.definition(), r, opts, warnings)? {
                    variants[target].binding = Binding::Defined(r);
                    variants[target].ty = ty;
                }
                variants[target].refs.push(r);
            }
        }
        let winner = variants.iter().position(|v| v.binding.definition().is_some()).expect("group has definitions");
        result.insert(
            name.into(),
            Resolution {
                selected: variants[winner].binding.definition().unwrap(),
                primary_loses: primary != winner,
                stubs: variants
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| *i != winner)
                    .map(|(_, v)| (v.binding.definition().unwrap_or(v.ty), v.refs))
                    .collect(),
            },
        );
    }
    Ok(result)
}
