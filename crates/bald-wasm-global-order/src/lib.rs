//! Resolving imported globals can introduce dependencies across input files.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_object::object::Object;
use hashbrown::HashMap;

/// Keep the existing order when possible, otherwise emit dependencies first.
/// An explicit stack bounds host stack usage even for long initializer chains.
pub fn order(
    objects: &[Object<'_>],
    globals: &mut Vec<Ref>,
    resolve: impl Fn(Ref) -> Ref,
) -> Result<()> {
    if !globals
        .iter()
        .any(|&(oi, gi)| objects[oi].global_refs[gi].iter().any(|r| r.kind == 2))
    {
        return Ok(());
    }
    let positions: HashMap<_, _> = globals.iter().enumerate().map(|(i, &r)| (r, i)).collect();
    // Store all edges together: one small Vec per global otherwise allocates
    // even for the common single-dependency initializer chain.
    let mut dependencies = Vec::with_capacity(globals.len());
    let mut starts = Vec::with_capacity(globals.len() + 1);
    starts.push(0);
    for &(oi, gi) in globals.iter() {
        let object = &objects[oi];
        let mut add = |si| -> Result<()> {
            let target = resolve((oi, si));
            let symbol = &objects[target.0].symbols[target.1];
            // GOT relocations address imported linker globals instead.
            if symbol.kind != 2 || symbol.undefined() {
                return Ok(());
            }
            let key = (
                target.0,
                symbol.index as usize - objects[target.0].globals.len(),
            );
            dependencies.push(
                *positions
                    .get(&key)
                    .context("global initializer references a discarded global")?,
            );
            Ok(())
        };
        let references = &object.global_refs[gi];
        if !references.iter().any(|r| r.kind == 2) {
            starts.push(dependencies.len());
            continue;
        }
        let relocs = object.relocs(&object.defined_globals[gi]);
        // Short rows keep the original search and avoid all cursor setup scans.
        if references.len() > 8
            && relocs.iter().len() > 8
            && references.is_sorted_by_key(|r| r.start)
            && relocs.iter().is_sorted_by_key(|r| r.offset)
        {
            ordered_dependencies(object, gi, &mut add)?;
            starts.push(dependencies.len());
            continue;
        }
        for reference in references.iter().filter(|r| r.kind == 2) {
            let si = match relocs.iter().find(|r| r.offset == reference.start) {
                Some(rel) if rel.kind == 6 => continue,
                Some(rel) => rel.index(),
                None => object.initializer_symbol(reference)?,
            };
            add(si)?;
        }
        starts.push(dependencies.len());
    }
    if starts
        .windows(2)
        .enumerate()
        .all(|(i, range)| dependencies[range[0]..range[1]].iter().all(|&d| d < i))
    {
        return Ok(());
    }
    let mut state = vec![0u8; globals.len()];
    let mut ordered = Vec::with_capacity(globals.len());
    let mut stack = Vec::new();
    for start in 0..globals.len() {
        if state[start] == 2 {
            continue;
        }
        state[start] = 1;
        stack.push((start, 0));
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            if let Some(&dependency) = dependencies[starts[node]..starts[node + 1]].get(*next) {
                *next += 1;
                ensure!(
                    state[dependency] != 1,
                    "cyclic global initializer in {}",
                    objects[globals[dependency].0].name
                );
                if state[dependency] == 0 {
                    state[dependency] = 1;
                    stack.push((dependency, 0));
                }
            } else {
                state[node] = 2;
                ordered.push(globals[node]);
                stack.pop();
            }
        }
    }
    *globals = ordered;
    Ok(())
}

// Keep cursor state out of the small/unordered search's register allocation.
#[inline(never)]
fn ordered_dependencies(
    object: &Object<'_>,
    global: usize,
    mut add: impl FnMut(usize) -> Result<()>,
) -> Result<()> {
    let mut remaining = object
        .relocs(&object.defined_globals[global])
        .iter()
        .peekable();
    for reference in object.global_refs[global].iter().filter(|r| r.kind == 2) {
        while remaining.peek().is_some_and(|r| r.offset < reference.start) {
            remaining.next();
        }
        // Keep the first match for duplicate relocations and repeated queries.
        let si = match remaining.peek().filter(|r| r.offset == reference.start) {
            // A type relocation's index must never become a symbol coordinate.
            Some(rel) if rel.kind == 6 => continue,
            Some(rel) => rel.index(),
            None => object.initializer_symbol(reference)?,
        };
        add(si)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
