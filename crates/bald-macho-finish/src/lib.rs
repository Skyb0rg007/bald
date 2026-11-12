//! Final Mach-O image orchestration.

use anyhow::Result;
use bald_macho_core::{Arch, Def, Imports, MachoPlacements, OutSec, OutputMode, SegOut};
use bald_macho_dylib::MachoDylib;
use bald_macho_exports::{ExportInputs, Exports, collect as collect_exports};
use bald_macho_finish_dyld::{DyldContext, DyldFixups, DyldImage, DyldInput, DyldMode, plan as plan_dyld};
use bald_macho_finish_emit::{
    EmitConfig, EmitContext, EmitImage, EmitInput, EmitOptions, EmitOutput, EmitSymbols, emit,
};
use bald_macho_finish_relocate::{RelocateInput, UnwindInput, relocate, write_unwind};
use bald_macho_ids::{DylibOrdinal, OutputSectionId, PersonalityId, TlvpSlotId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Symbol as CommonSymbol;
use bald_macho_names::{NameId, NameTable, ObjectNames, SymbolKey};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;

pub struct FinishInput<'a> {
    pub context: FinishContext<'a>,
    pub config: FinishConfig,
    pub fixups: FinishFixups,
    pub image: FinishImage,
}

pub struct FinishContext<'a> {
    pub replan: Option<&'a bald_relink_reuse::Session>,
    pub output: &'a Path,
    pub early_output: Option<&'a std::fs::File>,
    pub phase: &'a mut dyn FnMut(&str),
    pub link: FinishLink<'a>,
    pub dynamic: FinishDynamic<'a>,
    pub policies: FinishPolicies<'a>,
}

pub struct FinishLink<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub folds: &'a bald_macho_atoms::Folds,
    pub names: &'a NameTable<'a>,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub hidden_weak: &'a FxHashSet<NameId>,
}

pub struct FinishDynamic<'a> {
    pub dylibs: &'a [MachoDylib],
    pub native_weak_overrides: &'a FxHashSet<&'a [u8]>,
    pub loader_weak_exports: &'a [Vec<u8>],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub imported_weak_defs: &'a FxHashSet<NameId>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub local_got_names: &'a [NameId],
    pub tlvp_names: &'a [NameId],
    pub pers_idx: &'a FxHashMap<SymbolKey, PersonalityId>,
    pub stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    /// Exported weak definitions dyld may coalesce; see
    /// `bald_macho_exports::weak_definitions`.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// Those of `weak_defs` that are a flat-namespace dylib's strong
    /// exports, bound by flat lookup rather than weak-bound.
    pub interposable: &'a FxHashSet<NameId>,
    /// Imports the export trie re-exports from their dylibs.
    pub reexports: &'a [(NameId, NameId)],
    /// Positive load-command ordinals preserved when imports use flat lookup.
    pub reexport_ordinals: Option<&'a FxHashMap<NameId, DylibOrdinal>>,
}

pub struct FinishPolicies<'a> {
    pub optimize_hints: bool,
    pub demangle: bool,
    pub emit: EmitOptions<'a>,
}

pub struct FinishConfig {
    pub arch: Arch,
    pub mode: OutputMode,
    pub page: u64,
    pub arm64e: bool,
    pub chained: bool,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub dylib_uses: Vec<bald_macho_core::DylibUse>,
}

pub struct FinishFixups {
    pub imports: Imports,
    pub common_syms: Vec<CommonSymbol>,
    pub local_got_rebases: Vec<u64>,
    pub tlvp_rebases: Vec<(u64, u64)>,
    pub tlvp_imports: Vec<(TlvpSlotId, NameId)>,
    pub tlvp_sec: Option<OutputSectionId>,
    pub unwind_sec: Option<OutputSectionId>,
    pub stubs_sec: Option<OutputSectionId>,
    pub got_sec: Option<OutputSectionId>,
    pub got_addr: u64,
    pub tlvp_addr: u64,
    pub thunks: bald_macho_thunks::BranchThunks,
}

pub struct FinishImage {
    pub out: Vec<u8>,
    pub out_secs: Vec<OutSec>,
    pub text_out: Vec<OutputSectionId>,
    pub sec_order: Vec<OutputSectionId>,
    pub entry_addr: u64,
    pub init_routine: Option<u64>,
    pub text_filesize: u64,
    pub text_vmsize: u64,
    pub data_fileoff: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
}

/// Resolve weakness before flat lookup replaces the chosen provider's ordinal.
pub fn imported_weak_definitions(
    dylibs: &[MachoDylib],
    names: &NameTable<'_>,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    loader_weak_exports: &[Vec<u8>],
) -> FxHashSet<NameId> {
    let mut imported_weak_defs: FxHashSet<NameId> = dylibs
        .iter()
        .enumerate()
        .flat_map(|(index, dylib)| {
            dylib.weak_exports.iter().filter_map(move |symbol| {
                let name = names.find(symbol)?;
                let ordinal = import_ordinal.get(&name)?;
                (ordinal.raw() == index as i64 + 1).then_some(name)
            })
        })
        .collect();
    imported_weak_defs.extend(loader_weak_exports.iter().filter_map(|symbol| {
        let name = names.find(symbol)?;
        (import_ordinal
            .get(&name)
            .is_some_and(|ordinal| ordinal.raw() == i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE)))
        .then_some(name)
    }));
    imported_weak_defs
}

pub fn finish(input: FinishInput<'_>) -> Result<EmitOutput> {
    let FinishInput { context, config, fixups, mut image } = input;
    let base = context.policies.emit.commands.header.base(config.mode);

    let dylib_weak_exports: FxHashSet<&[u8]> = context
        .dynamic
        .dylibs
        .iter()
        .flat_map(|dylib| dylib.weak_exports.iter().map(Vec::as_slice))
        .chain(context.dynamic.loader_weak_exports.iter().map(Vec::as_slice))
        .chain(context.dynamic.native_weak_overrides.iter().copied())
        .collect();
    let imported_weak_defs = context.dynamic.imported_weak_defs;
    // Addresses are final, so the exports are known now. Their trie is
    // mostly serial work, so it is encoded on its own thread while the
    // image is relocated and the other dyld blobs are built.
    let Exports { strong_overrides, mut exports, mut weak_exports } = collect_exports(&ExportInputs {
        objects: context.link.objects,
        placements: context.link.placements,
        sections: &image.out_secs,
        globals: context.link.globals,
        hidden_weak: context.link.hidden_weak,
        object_names: context.link.object_names,
        common_symbols: &fixups.common_syms,
        names: context.link.names,
        aliases: context.policies.emit.symbols.aliases,
        exported: context.policies.emit.symbols.exported,
        unexported: context.policies.emit.symbols.unexported,
        dylib_weak_exports: &dylib_weak_exports,
        mode: config.mode,
        base,
    });
    // A re-export names its dylib by ordinal, and is weak if the dylib's
    // definition is, which makes the image MH_WEAK_DEFINES, as in ld64.
    let reexport_tlv: FxHashSet<&[u8]> = if context.dynamic.reexports.is_empty() {
        FxHashSet::default()
    } else {
        context.dynamic.dylibs.iter().flat_map(|d| d.thread_local_exports.iter().map(Vec::as_slice)).collect()
    };
    let reexport_ordinals = context.dynamic.reexport_ordinals.unwrap_or(context.dynamic.import_ordinal);
    for &(name, target) in context.dynamic.reexports {
        let Some(ordinal) = reexport_ordinals.get(&target) else {
            continue;
        };
        let bytes = &context.link.names[name];
        let weak = imported_weak_defs.contains(&target);
        weak_exports |= weak;
        exports.push(bald_macho_dyld::Export {
            name: bytes,
            addr: ordinal.raw() as u64,
            weak,
            thread_local: reexport_tlv.contains(&context.link.names[target]),
            absolute: false,
            reexport: Some(if name == target { b"" } else { &context.link.names[target] }),
        });
    }
    let (export, dyld) = bald_execution::threads::scope(|scope| {
        let export = scope.spawn(|| bald_macho_dyld::encode_exports_reusing(exports, context.replan));
        let dyld = (|| -> Result<_> {
            // Planning the dyld blobs reads only the layout, so it runs while
            // the image is relocated and its unwind info written; only the
            // chained fixups wait for the relocated image.
            let (written, plan) = rayon::join(
                || -> Result<()> {
                    relocate(RelocateInput {
                        output: &mut image.out,
                        sections: &image.out_secs,
                        placements: context.link.placements,
                        objects: context.link.objects,
                        folds: context.link.folds,
                        object_names: context.link.object_names,
                        globals: context.link.globals,
                        imports: &fixups.imports,
                        arch: config.arch,
                        optimize_hints: context.policies.optimize_hints,
                        demangle: context.policies.demangle,
                        weak_defs: context.dynamic.weak_defs,
                        rebased_got: &fixups.local_got_rebases,
                        thunks: &fixups.thunks,
                    })?;
                    write_unwind(UnwindInput {
                        arch: config.arch,
                        output: &mut image.out,
                        sections: &image.out_secs,
                        placements: context.link.placements,
                        objects: context.link.objects,
                        imports: &fixups.imports,
                        object_names: context.link.object_names,
                        personality_indices: context.dynamic.pers_idx,
                        unwind_section: fixups.unwind_sec,
                        base,
                    })
                },
                || {
                    plan_dyld(DyldInput {
                        context: DyldContext {
                            objects: context.link.objects,
                            placements: context.link.placements,
                            names: context.link.names,
                            object_names: context.link.object_names,
                            globals: context.link.globals,
                            import_ordinals: context.dynamic.import_ordinal,
                            weak_imports: context.dynamic.weak_imports,
                            imported_weak_defs,
                            weak_defs: context.dynamic.weak_defs,
                            strong_overrides: &strong_overrides,
                            interposable: context.dynamic.interposable,
                        },
                        image: DyldImage {
                            sections: &image.out_secs,
                            data_segments: &image.data_segs,
                            base,
                            page: config.page,
                            text_vmsize: image.text_vmsize,
                            data_fileoff: image.data_fileoff,
                            data_vmaddr: image.data_vmaddr,
                            data_vmsize: image.data_vmsize,
                        },
                        fixups: DyldFixups {
                            imports: &fixups.imports,
                            local_got_rebases: &fixups.local_got_rebases,
                            tlvp_rebases: &fixups.tlvp_rebases,
                            tlvp_imports: &fixups.tlvp_imports,
                            got_names: context.dynamic.got_names,
                            got_addr: fixups.got_addr,
                            tlvp_addr: fixups.tlvp_addr,
                        },
                        mode: DyldMode {
                            output: config.mode,
                            chained: config.chained,
                            arm64e: config.arm64e,
                            legacy_chained: !bald_macho_core::offset_chained_pointers(
                                context.policies.emit.commands.platform_version,
                            ),
                            no_pie: context.policies.emit.commands.header.no_pie,
                        },
                    })
                },
            );
            written?;
            (context.phase)("macho-relocate");
            let dyld = plan?.apply(&mut image.out)?;
            (context.phase)("macho-blobs");
            Ok(dyld)
        })();
        (export.join().expect("export trie encoding panicked"), dyld)
    });
    let mut dyld = dyld?;
    // An import nothing binds, which the command line asked for (`-u`, a
    // re-export), is still an undefined symbol, as in ld64 and ld64.lld.
    // Each bound import is listed once, so most links have none unbound.
    if dyld.import_symbols.len() < fixups.imports.names.len() {
        let bound: FxHashSet<NameId> = dyld.import_symbols.iter().copied().collect();
        let mut unbound: Vec<NameId> =
            (fixups.imports.names.iter().copied()).filter(|name| !bound.contains(name)).collect();
        let names = context.link.names;
        unbound.sort_unstable_by(|&left, &right| names[left].cmp(&names[right]));
        dyld.import_symbols.extend(unbound);
    }

    emit(
        EmitInput {
            context: EmitContext {
                output: context.output,
                options: context.policies.emit,
                objects: context.link.objects,
                dylibs: context.dynamic.dylibs,
                placements: context.link.placements,
                names: context.link.names,
                object_names: context.link.object_names,
                globals: context.link.globals,
                hidden_weak: context.link.hidden_weak,
            },
            symbols: EmitSymbols {
                dyld,
                export,
                weak_defines: weak_exports || !strong_overrides.is_empty(),
                weak_exports,
                common: &fixups.common_syms,
                local_got_names: context.dynamic.local_got_names,
                tlvp_names: context.dynamic.tlvp_names,
                tlvp_imports: &fixups.tlvp_imports,
                stub_names: context.dynamic.stub_names,
                got_names: context.dynamic.got_names,
                weak_imports: context.dynamic.weak_imports,
                weak_def_imports: imported_weak_defs,
                objc_stubs: &fixups.imports.objc_stub,
                tlvp_section: fixups.tlvp_sec,
                stubs_section: fixups.stubs_sec,
                got_section: fixups.got_sec,
            },
            image: EmitImage {
                output: image.out,
                sections: image.out_secs,
                text_sections: image.text_out,
                section_order: image.sec_order,
                data_segments: image.data_segs,
                entry_addr: image.entry_addr,
                init_routine: image.init_routine,
                text_filesize: image.text_filesize,
                text_vmsize: image.text_vmsize,
                data_vmaddr: image.data_vmaddr,
                data_vmsize: image.data_vmsize,
                linkedit_fileoff: image.linkedit_fileoff,
            },
            config: EmitConfig {
                arch: config.arch,
                mode: config.mode,
                page: config.page,
                chained: config.chained,
                install_name: config.install_name,
                sizeofcmds: config.sizeofcmds,
                dylib_uses: config.dylib_uses,
            },
        },
        context.early_output,
        context.phase,
    )
}
