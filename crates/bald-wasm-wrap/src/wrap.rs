//! Redirect symbol references while retaining an independently resolvable alias
//! for the original body. Partial output writes that alias under its original
//! name, so later objects still see the unwrapped definition.
use crate::{Options, link::function_type_index, object::Object};
use anyhow::{Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{blob, name as name_write, section, uint};
use hashbrown::HashSet;

/// The names that the effective wraps reference, as wasm-ld adds them. A
/// reference to `__real_` extracts nothing: wasm-ld resolves it to the
/// wrapped symbol only as the inputs already have it (see [`apply`]).
pub fn needed(wrapped: &[String], names: &mut crate::names::Names<'_>, needed: &mut HashSet<usize>) {
    for name in wrapped {
        needed.insert(names.intern(&format!("__wrap_{name}")));
    }
}

/// What [`needed`] does for a frontier kept incrementally: each decided
/// wrap's `__wrap_` name is needed from the decision on.
#[derive(Default)]
pub struct Wrappers(usize);

impl Wrappers {
    /// Record the wraps decided since the last call, adding their wrappers
    /// to `needed` where `unresolved`; returns the names added.
    pub fn decide(
        &mut self,
        wrapped: &[String],
        names: &mut crate::names::Names<'_>,
        needed: &mut HashSet<usize>,
        unresolved: impl Fn(usize, &crate::names::Names<'_>) -> bool,
    ) -> Vec<usize> {
        let mut added = Vec::new();
        for name in &wrapped[std::mem::replace(&mut self.0, wrapped.len())..] {
            let id = names.intern(&format!("__wrap_{name}"));
            if unresolved(id, names) && needed.insert(id) {
                added.push(id);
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
        if present(name) || self.wrapped.iter().any(|earlier| added == Some(earlier.as_str())) {
            self.wrapped.push(name.clone());
        }
        true
    }
}

/// Whether an active object references or defines `name`.
pub fn in_objects(objects: &[Object], active: &[bool], name: &str) -> bool {
    (objects.iter().zip(active)).any(|(o, &active)| active && o.symbols.iter().any(|s| !s.local() && s.name == name))
}

/// The name of the object that stands in for a missing wrapper; nothing
/// in it comes from the inputs, so diagnostics name its referrers instead.
const MISSING_WRAPPER: &str = "<wrapper for ";
pub fn is_missing_wrapper(object: &Object) -> bool {
    object.name.starts_with(MISSING_WRAPPER)
}

pub fn output_name<'a>(opts: &Options, name: &'a str) -> &'a str {
    name.strip_prefix("__real_").filter(|n| opts.wrap.contains(*n)).unwrap_or(name)
}
/// Preserve explicit import fields while undoing internal wrap aliases.
pub fn import_spelling<'a>(
    opts: &Options,
    mut import: bald_wasm_object::object::Import<'a>,
) -> bald_wasm_object::object::Import<'a> {
    import.name = output_name(opts, import.name);
    import
}

pub fn export_name(opts: &Options, name: &str) -> String {
    if opts.wrap.contains(name) { format!("__wrap_{name}") } else { output_name(opts, name).into() }
}

fn find_global(objects: &[Object], active: &[bool], name: &str) -> Option<Ref> {
    objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .find_map(|(oi, o)| o.symbols.iter().position(|s| !s.local() && s.name == name).map(|si| (oi, si)))
}

pub fn apply<'a>(
    opts: &Options,
    objects: &mut Vec<Object<'a>>,
    active: &mut Vec<bool>,
    defs: &mut bald_wasm_definitions::definitions::Definitions<'a>,
    storage: &'a bald_input_storage::LinkStorage,
) -> Result<()> {
    if opts.wrap.is_empty() {
        return Ok(());
    }
    // The original symbol keeps its insertion slot when --wrap redirects its
    // references. Partial links retain that original import through __real_.
    if objects.iter().all(|object| object.symbol_ranks.is_empty()) {
        let mut ranks = hashbrown::HashMap::new();
        for (object, &active) in objects.iter_mut().zip(active.iter()) {
            if !active {
                continue;
            }
            object.symbol_ranks = object
                .symbols
                .iter()
                .map(|symbol| {
                    if symbol.local() {
                        usize::MAX
                    } else {
                        let next = ranks.len();
                        *ranks.entry(symbol.name).or_insert(next)
                    }
                })
                .collect();
            object.symbol_end_rank = Some(ranks.len());
        }
    }
    // As in wasm-ld, every --wrap maps the symbols as they were before any
    // wrapping: with --wrap=foo --wrap=__wrap_foo, foo still reaches the
    // __wrap_foo definition, and only __wrap_foo's own references move on.
    let mut wrapped = Vec::new();
    for name in opts.wrap_order.iter().filter(|name| opts.wrap.contains(*name)) {
        let original = defs.get(name.as_str()).copied().or_else(|| find_global(objects, active, name));
        let Some(original) = original else {
            // Only an archive member nothing extracted has the wrapped
            // symbol. wasm-ld then resolves __real_ to that lazy symbol and
            // calls an arbitrary function; a call to it traps here instead,
            // as to a missing weak function.
            let real = format!("__real_{name}");
            let final_link = !opts.relocatable();
            for (object, _) in (objects.iter_mut().zip(&*active)).filter(|(_, a)| **a && final_link) {
                for s in &mut object.symbols {
                    if s.kind == 0 && s.undefined() && !s.local() && s.name == real {
                        s.flags |= 1;
                    }
                }
            }
            continue;
        };
        ensure!(objects[original.0].symbols[original.1].kind == 0, "--wrap requires a function symbol: {name}");
        let wrapper = format!("__wrap_{name}");
        let target = defs.get(wrapper.as_str()).copied().or_else(|| find_global(objects, active, &wrapper));
        wrapped.push((name, original, wrapper, target));
    }
    let mut renames = hashbrown::HashMap::new();
    let mut rename_ranks = hashbrown::HashMap::new();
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
            objects.push(crate::parse::parse(format!("{MISSING_WRAPPER}{name}>"), storage.retain(bytes))?);
            active.push(true);
            (index, 0)
        };
        ensure!(objects[target.0].symbols[target.1].kind == 0, "wrapper is not a function: {wrapper}");
        let real = storage.retain(format!("__real_{name}")).as_str();
        let original_rank = objects[original.0].symbol_ranks.get(original.1).copied().unwrap_or(usize::MAX);
        rename_ranks.insert(real, original_rank);
        let wrapper = storage.retain(wrapper).as_str();
        let mut alias = objects[original.0].symbols[original.1].clone();
        alias.name = real;
        let alias_ref = (original.0, objects[original.0].symbols.len());
        objects[original.0].initializer_symbols.take();
        objects[original.0].symbols.push(alias);
        if let Some(&rank) = objects[original.0].symbol_ranks.get(original.1) {
            objects[original.0].symbol_ranks.resize(alias_ref.1, usize::MAX);
            objects[original.0].symbol_ranks.push(rank);
        }
        rename_ranks.insert(name.as_str(), objects[target.0].symbol_ranks.get(target.1).copied().unwrap_or(usize::MAX));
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
        // Wrapping redirects a reference to a different symbol. Its original
        // import attributes do not constrain the wrapper, which may itself be
        // a host import. The __real_ alias still carries the original spelling.
        object.import_constraints.retain(|&si| !renames.contains_key(object.symbols[si].name));
        for (si, s) in object.symbols.iter_mut().enumerate() {
            if !s.local()
                && let Some(&wrapper) = renames.get(s.name)
            {
                if s.undefined() {
                    object.redirected_imports.push(si);
                }
                if let Some(rank) = object.symbol_ranks.get_mut(si) {
                    *rank = rename_ranks[s.name];
                }
                s.name = wrapper;
            } else if !s.local()
                && s.name.starts_with("__real_")
                && let Some(&rank) = rename_ranks.get(s.name)
            {
                if let Some(slot) = object.symbol_ranks.get_mut(si) {
                    *slot = rank;
                }
            }
        }
    }
    Ok(())
}
