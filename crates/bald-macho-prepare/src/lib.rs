mod atoms;
mod dylibs;
mod sections;
mod symbols;

use anyhow::Result;
use bald_macho_core::{Arch, Def, OutSec, OutputKind, TEXT_BASE, validate_architecture};
use bald_macho_ids::DylibOrdinal;
use bald_macho_input::{MachoDylib, MachoObject};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Prepared<'link> {
    pub arch: Arch,
    pub page: u64,
    pub stub_size: usize,
    pub bundle: bool,
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub base: u64,
    pub has_dyld: bool,
    pub weak_dylib: Vec<bool>,
    pub names: NameTable,
    pub object_names: ObjectNames,
    pub import_ordinal: FxHashMap<NameId, DylibOrdinal>,
    pub flat_ok: bool,
    pub objects: Vec<MachoObject<'link>>,
    pub dylibs: Vec<MachoDylib>,
    pub folds: bald_macho_atoms::Folds,
    pub live: Option<bald_macho_live::LiveSections>,
    pub out_secs: Vec<OutSec>,
    pub placements: bald_macho_core::MachoPlacements,
    pub globals: FxHashMap<NameId, Def>,
    pub commons: FxHashMap<NameId, (u64, u32)>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub weak_imports: FxHashSet<NameId>,
}

#[derive(Clone, Copy)]
pub struct PrepareOptions<'a> {
    pub kind: OutputKind,
    pub entry: &'a str,
    pub order_file: Option<&'a [String]>,
    pub icf: bald_macho_atoms::IcfMode,
    pub dead_strip: bool,
    pub undefined_dynamic: bool,
    pub aliases: &'a [(String, String)],
    pub init: Option<&'a str>,
}

pub fn prepare<'link>(
    opts: PrepareOptions<'_>,
    mut objects: Vec<MachoObject<'link>>,
    dylibs: Vec<MachoDylib>,
    weak_dylibs: &[bool],
    phase: &mut dyn FnMut(&str),
) -> Result<Prepared<'link>> {
    let arch = validate_architecture(
        objects
            .iter()
            .map(|object| (object.name.as_str(), object.cputype)),
    )?;
    let bundle = opts.kind == OutputKind::Bundle;
    let dylib = opts.kind == OutputKind::Dylib || bundle;
    let dynamic_exe = !dylib && !dylibs.is_empty();
    let base = if dylib { 0 } else { TEXT_BASE };
    let mut names = NameTable::default();
    let mut object_names = ObjectNames::with_capacity(
        objects.len(),
        objects.iter().map(|object| object.symbols.len()).sum(),
    );
    for object in &objects {
        object_names.start_object();
        for symbol in &object.symbols {
            object_names.push(names.intern(object.sym_name(symbol)));
        }
    }
    object_names.finish();
    for (real, alias) in opts.aliases {
        names.intern(real.as_bytes());
        names.intern(alias.as_bytes());
    }
    names.intern(b"___dso_handle");
    names.intern(if dylib {
        b"__mh_dylib_header"
    } else {
        b"__mh_execute_header"
    });
    let dylib_plan = dylibs::plan(dylibs, weak_dylibs, &mut names);

    let atoms::Plan { folds, live } = atoms::plan(
        atoms::AtomOptions {
            icf: opts.icf,
            dead_strip: opts.dead_strip,
            entry: opts.entry,
            init: opts.init,
            aliases: opts.aliases,
        },
        &mut objects,
        dylib,
    );
    phase("macho-icf");
    let sections::Plan {
        output: out_secs,
        placements,
    } = sections::merge(opts.order_file, &objects, &folds, live.as_ref())?;
    phase("macho-merge");
    let symbols::Plan {
        globals,
        commons,
        alias_common_targets,
        weak_imports,
    } = symbols::resolve(symbols::ResolveInputs {
        aliases: opts.aliases,
        objects: &objects,
        base,
        dylib,
        weak_dylibs: &dylib_plan.weak,
        import_ordinal: &dylib_plan.import_ordinal,
        names: &mut names,
        object_names: &object_names,
    })?;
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
        names,
        object_names,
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
