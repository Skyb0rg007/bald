//! Edits to a [`Program`] and to the link around it. Targets are indices
//! taken modulo what exists, so a fixed scenario stays meaningful whatever
//! the seed generated, and a random edit is always well-formed. An edit
//! that would break the program's rules (one strong definition per name,
//! at least one unit) does nothing and says so.

use crate::program::{Dialect, Program, Vis};
use crate::rng::Rng;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    /// A body constant changes; usually the same size.
    BodyConstant(usize, usize),
    /// A body gains or loses operations.
    BodyResize(usize, usize),
    /// A function of every unit gains an operation: the edit of a header
    /// they all include, which a first patch lays out on every core.
    Wide(usize),
    /// A data, rodata or TLS global's initial values change.
    DataValues(usize, usize),
    GlobalResize(usize, usize),
    /// A global moves between data, rodata, BSS and TLS.
    GlobalKind(usize, usize),
    AddFunc(usize),
    RemoveFunc(usize, usize),
    AddGlobal(usize),
    RemoveGlobal(usize, usize),
    /// A function or global turns weak or strong.
    ToggleWeak(usize, usize),
    /// A function or global changes visibility.
    Visibility(usize, usize),
    /// A strong definition overrides a weak one from another unit.
    AddOverride(usize),
    /// A function gains or loses a call or a global use.
    Rewire(usize, usize),
    AddUnit,
    RemoveUnit(usize),
    ReorderUnits,
    /// A unit moves into or out of the archive.
    ToggleArchive(usize),
    /// A unit is named through a symlink to a versioned object, or directly.
    ToggleSymlink(usize),
    /// A unit's compiler flags change.
    CompileFlags(usize),
    /// A unit returns to an earlier version (through its symlink, if any).
    Revert(usize),
    /// An input is rewritten with the same bytes.
    Touch(usize),
    /// A body constant changes and the object keeps its old mtime
    /// (`cp -p`, `touch -r`).
    Racy(usize, usize),
    /// A link flag from the format's catalog toggles.
    LinkFlag(usize),
    /// The symbol ordering file is reshuffled, added or removed.
    Order,
    /// The linker script changes.
    Script,
    /// The version script changes.
    VersionScript,
}

impl Edit {
    /// A random edit; link edits only when `link_edits` (the format has
    /// something to toggle).
    pub fn random(rng: &mut Rng, link_edits: bool) -> Edit {
        let (a, b) = (rng.below(64), rng.below(64));
        let weights = [14, 8, 8, 3, 3, 3, 3, 3, 3, 4, 3, 3, 4, 2, 2, 2, 3, 2, 2, 3, 4, 4, 0, 0, 0, 0, 3];
        let mut weights = weights.to_vec();
        if link_edits {
            weights[22..26].copy_from_slice(&[6, 2, 2, 2]);
        }
        match rng.weighted(&weights) {
            0 => Edit::BodyConstant(a, b),
            1 => Edit::BodyResize(a, b),
            2 => Edit::DataValues(a, b),
            3 => Edit::GlobalResize(a, b),
            4 => Edit::GlobalKind(a, b),
            5 => Edit::AddFunc(a),
            6 => Edit::RemoveFunc(a, b),
            7 => Edit::AddGlobal(a),
            8 => Edit::RemoveGlobal(a, b),
            9 => Edit::ToggleWeak(a, b),
            10 => Edit::Visibility(a, b),
            11 => Edit::AddOverride(a),
            12 => Edit::Rewire(a, b),
            13 => Edit::AddUnit,
            14 => Edit::RemoveUnit(a),
            15 => Edit::ReorderUnits,
            16 => Edit::ToggleArchive(a),
            17 => Edit::ToggleSymlink(a),
            18 => Edit::CompileFlags(a),
            19 => Edit::Revert(a),
            20 => Edit::Touch(a),
            21 => Edit::Racy(a, b),
            22 => Edit::LinkFlag(a),
            23 => Edit::Order,
            24 => Edit::Script,
            25 => Edit::VersionScript,
            _ => Edit::Wide(a),
        }
    }
}

fn small_constant(rng: &mut Rng, old: u32) -> u32 {
    // Stay on the same side of 128 so an x86 immediate keeps its width.
    if old < 128 { rng.range(1, 127) } else { rng.range(128, 100_000) }
}

/// Apply a model edit; returns what happened. Edits that act on files or
/// on the link (and `Revert`) are the session's and return `None`.
pub fn apply(program: &mut Program, edit: Edit, rng: &mut Rng, dialect: &Dialect) -> Option<String> {
    let units = program.units.len();
    let unit = |i: usize| i % units;
    let text = match edit {
        Edit::BodyConstant(u, f) | Edit::Racy(u, f) => {
            let unit = &mut program.units[unit(u)];
            let Some(func) = nth(&mut unit.funcs, f) else {
                return Some("no function".into());
            };
            if func.ops.is_empty() || rng.chance(25) {
                func.base = small_constant(rng, func.base);
            } else {
                let at = rng.below(func.ops.len());
                func.ops[at].1 = small_constant(rng, func.ops[at].1);
            }
            format!("constant in {}", func.name)
        }
        Edit::BodyResize(u, f) => {
            let unit = &mut program.units[unit(u)];
            let Some(func) = nth(&mut unit.funcs, f) else {
                return Some("no function".into());
            };
            let grow = func.ops.len() < 2 || rng.chance(55);
            for _ in 0..rng.range(1, 4) {
                if grow {
                    func.ops.push((rng.below(5) as u8, rng.range(1, 100)));
                } else if !func.ops.is_empty() {
                    func.ops.remove(rng.below(func.ops.len()));
                }
            }
            format!("{} {} to {} ops", if grow { "grow" } else { "shrink" }, func.name, func.ops.len())
        }
        Edit::Wide(f) => {
            for unit in &mut program.units {
                if let Some(func) = nth(&mut unit.funcs, f) {
                    func.ops.push((rng.below(5) as u8, rng.range(1, 100)));
                }
            }
            "an operation more in every unit".into()
        }
        Edit::DataValues(u, g) => {
            let unit = &mut program.units[unit(u)];
            let Some(global) = nth(&mut unit.globals, g) else {
                return Some("no global".into());
            };
            let at = rng.below(global.values.len());
            global.values[at] = rng.range(1, 1000);
            format!("value {at} of {}", global.name)
        }
        Edit::GlobalResize(u, g) => {
            let unit = &mut program.units[unit(u)];
            let Some(global) = nth(&mut unit.globals, g) else {
                return Some("no global".into());
            };
            let length = rng.range(1, 33) as usize;
            global.values.resize(length, 7);
            format!("{} to {length} elements", global.name)
        }
        Edit::GlobalKind(u, g) => {
            let kind = Program::random_kind(rng, dialect);
            let unit = &mut program.units[unit(u)];
            let Some(global) = nth(&mut unit.globals, g) else {
                return Some("no global".into());
            };
            global.kind = kind;
            format!("{} to {kind:?}", global.name)
        }
        Edit::AddFunc(u) => {
            let mut func = program.random_func(rng);
            func.vis = *rng.pick(dialect.visibilities);
            let name = func.name.clone();
            program.units[unit(u)].funcs.push(func);
            format!("add {name}")
        }
        Edit::RemoveFunc(u, f) => {
            let unit = &mut program.units[unit(u)];
            if unit.funcs.is_empty() {
                return Some("no function".into());
            }
            let name = unit.funcs.remove(f % unit.funcs.len()).name;
            program.prune();
            format!("remove {name}")
        }
        Edit::AddGlobal(u) => {
            let global = program.random_global(rng, dialect);
            let name = global.name.clone();
            program.units[unit(u)].globals.push(global);
            format!("add {name}")
        }
        Edit::RemoveGlobal(u, g) => {
            let unit = &mut program.units[unit(u)];
            if unit.globals.is_empty() {
                return Some("no global".into());
            }
            let name = unit.globals.remove(g % unit.globals.len()).name;
            program.prune();
            format!("remove {name}")
        }
        Edit::ToggleWeak(u, i) => {
            if !dialect.weak {
                return Some("weak unsupported".into());
            }
            let index = unit(u);
            let funcs = program.units[index].funcs.len();
            if i % 2 == 0 && funcs > 0 {
                let func = &program.units[index].funcs[i / 2 % funcs];
                let name = func.name.clone();
                if func.weak && program.has_strong(&name) {
                    return Some(format!("{name} already has a strong definition"));
                }
                let func = &mut program.units[index].funcs[i / 2 % funcs];
                func.weak = !func.weak;
                format!("{name} weak={}", func.weak)
            } else {
                let Some(global) = nth(&mut program.units[index].globals, i / 2) else {
                    return Some("no global".into());
                };
                global.weak = !global.weak;
                format!("{} weak={}", global.name, global.weak)
            }
        }
        Edit::Visibility(u, i) => {
            let vis = *rng.pick(dialect.visibilities);
            let unit = &mut program.units[unit(u)];
            let name = if i % 2 == 0 && !unit.funcs.is_empty() {
                let n = unit.funcs.len();
                let func = &mut unit.funcs[i / 2 % n];
                func.vis = vis;
                func.name.clone()
            } else if let Some(global) = nth(&mut unit.globals, i / 2) {
                global.vis = vis;
                global.name.clone()
            } else {
                return Some("nothing to change".into());
            };
            format!("{name} visibility {vis:?}")
        }
        Edit::AddOverride(u) => {
            if !dialect.weak {
                return Some("weak unsupported".into());
            }
            let target = unit(u);
            let candidates: Vec<String> = program
                .units
                .iter()
                .enumerate()
                .filter(|&(index, _)| index != target)
                .flat_map(|(_, unit)| unit.funcs.iter())
                .filter(|f| f.weak)
                .map(|f| f.name.clone())
                .filter(|name| !program.has_strong(name))
                .filter(|name| !program.units[target].funcs.iter().any(|f| &f.name == name))
                .collect();
            if candidates.is_empty() {
                return Some("no weak function to override".into());
            }
            let name = rng.pick(&candidates).clone();
            let mut func = program.random_func(rng);
            func.name = name.clone();
            if func.calls.as_ref() == Some(&name) {
                func.calls = None;
            }
            program.units[target].funcs.push(func);
            format!("override {name} in unit {}", program.units[target].id)
        }
        Edit::Rewire(u, f) => {
            let funcs = program.func_names();
            let globals = program.global_names();
            let call = (rng.chance(50) && !funcs.is_empty()).then(|| rng.pick(&funcs).clone());
            let usage = (rng.chance(50) && !globals.is_empty()).then(|| rng.pick(&globals).clone());
            let unit = &mut program.units[unit(u)];
            let Some(func) = nth(&mut unit.funcs, f) else {
                return Some("no function".into());
            };
            func.calls = call;
            func.uses = usage;
            format!("{} calls {:?} uses {:?}", func.name, func.calls, func.uses)
        }
        Edit::AddUnit => {
            program.add_unit(rng, dialect);
            format!("add unit {}", program.next_id)
        }
        Edit::RemoveUnit(u) => {
            if units < 2 {
                return Some("last unit".into());
            }
            let id = program.units.remove(unit(u)).id;
            program.prune();
            format!("remove unit {id}")
        }
        Edit::ReorderUnits => {
            rng.shuffle(&mut program.units);
            let ids: Vec<u32> = program.units.iter().map(|u| u.id).collect();
            format!("order {ids:?}")
        }
        Edit::ToggleArchive(u) => {
            let unit = &mut program.units[unit(u)];
            unit.archived = !unit.archived;
            format!("unit {} archived={}", unit.id, unit.archived)
        }
        Edit::ToggleSymlink(u) => {
            let unit = &mut program.units[unit(u)];
            unit.symlinked = !unit.symlinked;
            format!("unit {} symlinked={}", unit.id, unit.symlinked)
        }
        Edit::CompileFlags(u) => {
            let unit = &mut program.units[unit(u)];
            if rng.chance(50) {
                unit.sections = !unit.sections;
            } else {
                unit.opt = rng.below(dialect.opt_levels.len());
            }
            format!("unit {} {} sections={}", unit.id, dialect.opt_levels[unit.opt], unit.sections)
        }
        Edit::Revert(_) | Edit::Touch(_) | Edit::LinkFlag(_) | Edit::Order | Edit::Script | Edit::VersionScript => {
            return None;
        }
    };
    Some(text)
}

fn nth<T>(items: &mut [T], index: usize) -> Option<&mut T> {
    let len = items.len();
    (len > 0).then(|| &mut items[index % len])
}

/// Visibilities for a target that has none to speak of.
pub const DEFAULT_ONLY: &[Vis] = &[Vis::Default];
/// ELF's three.
pub const ELF_VISIBILITIES: &[Vis] = &[Vis::Default, Vis::Hidden, Vis::Protected];
/// Mach-O and Wasm: default or hidden.
pub const HIDDEN_VISIBILITIES: &[Vis] = &[Vis::Default, Vis::Hidden];
