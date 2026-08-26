mod atoms;
mod dylibs;
mod sections;
mod symbols;

use anyhow::{Result, bail};
use bald_macho_core::{Arch, Def, MachoOpts, OutSec, OutputKind, Placement, TEXT_BASE};
use bald_macho_input::{MachoDylib, MachoObject};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Prepared {
    pub arch: Arch,
    pub page: u64,
    pub stub_size: usize,
    pub bundle: bool,
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub base: u64,
    pub has_dyld: bool,
    pub weak_dylib: Vec<bool>,
    pub import_ordinal: FxHashMap<Vec<u8>, i64>,
    pub flat_ok: bool,
    pub objects: Vec<MachoObject>,
    pub dylibs: Vec<MachoDylib>,
    pub folds: bald_macho_atoms::Folds,
    pub live: Option<Vec<Vec<bool>>>,
    pub out_secs: Vec<OutSec>,
    pub placements: Vec<Vec<Option<Placement>>>,
    pub globals: FxHashMap<Vec<u8>, Def>,
    pub commons: FxHashMap<Vec<u8>, (u64, u32)>,
    pub alias_common_targets: FxHashMap<Vec<u8>, Vec<u8>>,
    pub weak_imports: FxHashSet<Vec<u8>>,
}

pub fn prepare(
    opts: &MachoOpts<'_>,
    mut objects: Vec<MachoObject>,
    dylibs: Vec<MachoDylib>,
    weak_dylibs: &[bool],
    phase: &mut dyn FnMut(&str),
) -> Result<Prepared> {
    let arch = validate_architecture(&objects)?;
    let bundle = opts.kind == OutputKind::Bundle;
    let dylib = opts.kind == OutputKind::Dylib || bundle;
    let dynamic_exe = !dylib && !dylibs.is_empty();
    let base = if dylib { 0 } else { TEXT_BASE };
    let dylib_plan = dylibs::plan(dylibs, weak_dylibs);

    let atoms::Plan { folds, live } = atoms::plan(opts, &mut objects, dylib);
    phase("macho-icf");
    let sections::Plan {
        output: out_secs,
        placements,
    } = sections::merge(opts, &objects, &folds, live.as_deref());
    phase("macho-merge");
    let symbols::Plan {
        globals,
        commons,
        alias_common_targets,
        weak_imports,
    } = symbols::resolve(
        opts,
        &objects,
        base,
        dylib,
        &dylib_plan.weak,
        &dylib_plan.import_ordinal,
    )?;
    phase("macho-resolve");

    Ok(Prepared {
        arch,
        page: arch.page(),
        stub_size: arch.stub_size(),
        bundle,
        dylib,
        dynamic_exe,
        base,
        has_dyld: dylib || dynamic_exe,
        weak_dylib: dylib_plan.weak,
        import_ordinal: dylib_plan.import_ordinal,
        flat_ok: opts.undefined_dynamic,
        objects,
        dylibs: dylib_plan.dylibs,
        folds,
        live,
        out_secs,
        placements,
        globals,
        commons,
        alias_common_targets,
        weak_imports,
    })
}

fn validate_architecture(objects: &[MachoObject]) -> Result<Arch> {
    let arch = objects
        .first()
        .and_then(|object| Arch::from_cputype(object.cputype))
        .ok_or_else(|| anyhow::anyhow!("no inputs, or unsupported Mach-O architecture"))?;
    for object in objects {
        if Arch::from_cputype(object.cputype) != Some(arch) {
            bail!(
                "{}: mixed or unsupported architecture (cputype {:#x})",
                object.name,
                object.cputype
            );
        }
    }
    Ok(arch)
}
