//! Redirect symbol references while retaining an independently resolvable alias
//! for the original body. Partial output writes that alias under its original
//! name, so later objects still see the unwrapped definition.
use crate::{Options, link::function_type_index, object::Object};
use anyhow::{Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{blob, name as name_write, section, uint};
use hashbrown::HashSet;

/// The names that the effective wraps reference, as wasm-ld adds them:
/// `__real_` resolves to the original symbol.
pub fn needed(
    wrapped: &[String],
    names: &mut crate::names::Names<'_>,
    needed: &mut HashSet<usize>,
) {
    for name in wrapped {
        let real = format!("__real_{name}");
        if needed.remove(&names.intern(&real)) {
            needed.insert(names.intern(name));
        }
        needed.insert(names.intern(&format!("__wrap_{name}")));
    }
}

/// What [`needed`] does for a frontier kept incrementally: each decided
/// wrap's `__real_` name stands for the wrapped name, and its `__wrap_`
/// name is needed from the decision on.
#[derive(Default)]
pub struct RealNames(hashbrown::HashMap<usize, usize>, usize);

impl RealNames {
    /// The name a reference to `id` needs.
    pub fn map(&self, id: usize) -> usize {
        self.0.get(&id).copied().unwrap_or(id)
    }

    /// Map the `__real_` names in `needed`, for references added to it
    /// without [`Self::map`].
    pub fn apply(&self, needed: &mut HashSet<usize>) {
        for (real, &original) in &self.0 {
            if needed.remove(real) {
                needed.insert(original);
            }
        }
    }

    /// Record the wraps decided since the last call, taking their `__real_`
    /// names out of `needed` and adding the names they need instead, where
    /// `unresolved`; returns the names added.
    pub fn decide(
        &mut self,
        wrapped: &[String],
        names: &mut crate::names::Names<'_>,
        needed: &mut HashSet<usize>,
        unresolved: impl Fn(usize, &crate::names::Names<'_>) -> bool,
    ) -> Vec<usize> {
        let mut added = Vec::new();
        for name in &wrapped[std::mem::replace(&mut self.1, wrapped.len())..] {
            let real = names.intern(&format!("__real_{name}"));
            let original = names.intern(name);
            self.0.insert(real, original);
            let wrapper = names.intern(&format!("__wrap_{name}"));
            let original = needed.remove(&real).then_some(original);
            for id in original.into_iter().chain([wrapper]) {
                if unresolved(id, names) && needed.insert(id) {
                    added.push(id);
                }
            }
        }
        added
    }
}

/// wasm-ld takes each --wrap in turn once the inputs are loaded, and wraps a
/// name only if its symbol table then holds it; the members that wrapping
/// extracts can add names for the next --wrap only.
#[derive(Default)]
pub struct Wraps {
    /// The names wrapped so far, in command-line order.
    pub wrapped: Vec<String>,
    stage: usize,
}

impl Wraps {
    /// Decide the next --wrap, given whether the inputs so far reference or
    /// define a name; false when every --wrap is decided. A name an earlier
    /// wrap added (its `__real_` or `__wrap_` name) exists too.
    pub fn next(&mut self, opts: &Options, present: impl Fn(&str) -> bool) -> bool {
        let Some(name) = opts.wrap_order.get(self.stage) else {
            return false;
        };
        self.stage += 1;
        let added = (name.strip_prefix("__real_")).or_else(|| name.strip_prefix("__wrap_"));
        if present(name)
            || self
                .wrapped
                .iter()
                .any(|earlier| added == Some(earlier.as_str()))
        {
            self.wrapped.push(name.clone());
        }
        true
    }
}

/// Whether an active object references or defines `name`.
pub fn in_objects(objects: &[Object], active: &[bool], name: &str) -> bool {
    (objects.iter().zip(active))
        .any(|(o, &active)| active && o.symbols.iter().any(|s| !s.local() && s.name == name))
}

/// The name of the object that stands in for a missing wrapper; nothing
/// in it comes from the inputs, so diagnostics name its referrers instead.
const MISSING_WRAPPER: &str = "<wrapper for ";
pub fn is_missing_wrapper(object: &Object) -> bool {
    object.name.starts_with(MISSING_WRAPPER)
}

pub fn output_name<'a>(opts: &Options, name: &'a str) -> &'a str {
    name.strip_prefix("__real_")
        .filter(|n| opts.wrap.contains(*n))
        .unwrap_or(name)
}
pub fn export_name(opts: &Options, name: &str) -> String {
    if opts.wrap.contains(name) {
        format!("__wrap_{name}")
    } else {
        output_name(opts, name).into()
    }
}

fn find_global(objects: &[Object], active: &[bool], name: &str) -> Option<Ref> {
    objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .find_map(|(oi, o)| {
            o.symbols
                .iter()
                .position(|s| !s.local() && s.name == name)
                .map(|si| (oi, si))
        })
}

pub fn apply<'a>(
    opts: &Options,
    objects: &mut Vec<Object<'a>>,
    active: &mut Vec<bool>,
    defs: &mut bald_wasm_definitions::definitions::Definitions<'a>,
    storage: &'a bald_input_storage::LinkStorage,
) -> Result<()> {
    // As in wasm-ld, every --wrap maps the symbols as they were before any
    // wrapping: with --wrap=foo --wrap=__wrap_foo, foo still reaches the
    // __wrap_foo definition, and only __wrap_foo's own references move on.
    let mut wrapped = Vec::new();
    for name in opts
        .wrap_order
        .iter()
        .filter(|name| opts.wrap.contains(*name))
    {
        let original = defs
            .get(name.as_str())
            .copied()
            .or_else(|| find_global(objects, active, name));
        let Some(original) = original else { continue };
        ensure!(
            objects[original.0].symbols[original.1].kind == 0,
            "--wrap requires a function symbol: {name}"
        );
        let wrapper = format!("__wrap_{name}");
        let target = defs
            .get(wrapper.as_str())
            .copied()
            .or_else(|| find_global(objects, active, &wrapper));
        wrapped.push((name, original, wrapper, target));
    }
    let mut renames = hashbrown::HashMap::new();
    let mut targets = Vec::new();
    for (name, original, wrapper, target) in wrapped {
        let target = if let Some(target) = target {
            target
        } else {
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            let mut p = objects[original.0].type_info.section()?;
            section(&mut bytes, 1, &p);
            p.clear();
            uint(&mut p, 2);
            name_write(&mut p, "env");
            name_write(&mut p, &wrapper);
            p.push(0);
            uint(&mut p, function_type_index(objects, original)?);
            name_write(&mut p, "env");
            name_write(&mut p, "__linear_memory");
            p.push(2);
            uint(&mut p, if objects[original.0].memory64 { 4 } else { 0 });
            uint(&mut p, 0);
            section(&mut bytes, 2, &p);
            p.clear();
            name_write(&mut p, "linking");
            p.extend([2, 8]);
            let symbols = vec![1, 0, 0x10, 0];
            blob(&mut p, &symbols);
            section(&mut bytes, 0, &p);
            let index = objects.len();
            objects.push(crate::parse::parse(
                format!("{MISSING_WRAPPER}{name}>"),
                storage.retain(bytes),
            )?);
            active.push(true);
            (index, 0)
        };
        ensure!(
            objects[target.0].symbols[target.1].kind == 0,
            "wrapper is not a function: {wrapper}"
        );
        let real = storage.retain(format!("__real_{name}")).as_str();
        let wrapper = storage.retain(wrapper).as_str();
        let mut alias = objects[original.0].symbols[original.1].clone();
        alias.name = real;
        let alias_ref = (original.0, objects[original.0].symbols.len());
        objects[original.0].initializer_symbols.take();
        objects[original.0].symbols.push(alias);
        renames.insert(name.as_str(), wrapper);
        defs.insert(real, alias_ref);
        defs.insert(storage.retain(name.clone()), target);
        targets.push((wrapper, target));
    }
    // The references a wrapper's name keys are those renamed from the
    // wrapped name, so that key wins over a lookup of the wrapper itself.
    for (wrapper, target) in targets {
        defs.insert(wrapper, target);
    }
    for (i, object) in objects.iter_mut().enumerate() {
        if !active[i] {
            continue;
        }
        for s in &mut object.symbols {
            if !s.local()
                && let Some(&wrapper) = renames.get(s.name)
            {
                s.name = wrapper;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{RealNames, needed};
    use hashbrown::HashSet;

    #[test]
    fn real_names_match_the_full_mapping() {
        // An incrementally kept frontier, with each wrap mapped when it is
        // decided, holds what the full mapping gives the same references.
        let mut names = crate::names::Names::default();
        let ids: Vec<usize> = ["a", "__real_a", "b", "__real_b", "__wrap_b", "c"]
            .iter()
            .map(|n| names.intern(n))
            .collect();
        let (real_a, real_b, wrap_b) = (ids[1], ids[3], ids[4]);
        let mut real_names = RealNames::default();
        // __real_a and __real_b are referenced before any wrap is decided;
        // b's wrapper is already defined.
        let mut kept: HashSet<usize> = [real_a, real_b, ids[5]].into();
        let mut wrapped = vec!["a".to_owned()];
        let unresolved = |id: usize, _: &crate::names::Names<'_>| id != wrap_b;
        let added = real_names.decide(&wrapped, &mut names, &mut kept, unresolved);
        assert_eq!(added, [ids[0], names.find("__wrap_a").unwrap()]);
        wrapped.push("b".to_owned());
        let added = real_names.decide(&wrapped, &mut names, &mut kept, unresolved);
        assert_eq!(added, [ids[2]]);
        // A later reference to __real_a needs a.
        assert_eq!(real_names.map(real_a), ids[0]);
        let mut full: HashSet<usize> = [real_a, real_b, ids[5]].into();
        needed(&wrapped, &mut names, &mut full);
        full.remove(&wrap_b);
        assert_eq!(kept, full);
    }
}
