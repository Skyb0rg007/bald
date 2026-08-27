//! Final Mach-O image orchestration.

use anyhow::Result;
use bald_macho_core::{Arch, Def, Imports, MachoOpts, OutSec, Placement, SegOut};
use bald_macho_finish_dyld::{
    DyldContext, DyldFixups, DyldImage, DyldInput, DyldMode, build as build_dyld,
};
use bald_macho_finish_emit::{EmitConfig, EmitContext, EmitImage, EmitInput, EmitSymbols, emit};
use bald_macho_finish_relocate::{RelocateInput, UnwindInput, relocate, write_unwind};
use bald_macho_input::{MachoDylib, MachoObject};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;

pub struct FinishInput<'a, 'names> {
    pub context: FinishContext<'a, 'names>,
    pub config: FinishConfig,
    pub fixups: FinishFixups,
    pub image: FinishImage,
}

pub struct FinishContext<'a, 'names> {
    pub output: &'a Path,
    pub opts: &'a MachoOpts<'a>,
    pub phase: &'a mut dyn FnMut(&str),
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub placements: &'a [Vec<Option<Placement>>],
    pub folds: &'a bald_macho_atoms::Folds,
    pub globals: &'a FxHashMap<&'names [u8], Def>,
    pub import_ordinal: &'a FxHashMap<Vec<u8>, i64>,
    pub weak_imports: &'a FxHashSet<Vec<u8>>,
    pub local_got_names: &'a [Vec<u8>],
    pub tlvp_names: &'a [Vec<u8>],
    pub pers_idx: &'a FxHashMap<Vec<u8>, usize>,
    pub stub_names: &'a [Vec<u8>],
    pub got_names: &'a [Vec<u8>],
}

pub struct FinishConfig {
    pub arch: Arch,
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub has_dyld: bool,
    pub base: u64,
    pub page: u64,
    pub arm64e: bool,
    pub chained: bool,
    pub flat_ok: bool,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub bundle: bool,
    pub weak_dylib: Vec<bool>,
}

pub struct FinishFixups {
    pub imports: Imports,
    pub common_syms: Vec<(Vec<u8>, u64, u8)>,
    pub local_got_rebases: Vec<u64>,
    pub tlvp_rebases: Vec<(u64, u64)>,
    pub tlvp_imports: Vec<(usize, Vec<u8>)>,
    pub tlvp_sec: Option<usize>,
    pub unwind_sec: Option<usize>,
    pub stubs_sec: Option<usize>,
    pub got_sec: Option<usize>,
    pub got_addr: u64,
    pub tlvp_addr: u64,
}

pub struct FinishImage {
    pub out: Vec<u8>,
    pub out_secs: Vec<OutSec>,
    pub text_out: Vec<usize>,
    pub data_out: Vec<usize>,
    pub sec_order: Vec<usize>,
    pub entry_addr: u64,
    pub text_filesize: u64,
    pub text_vmsize: u64,
    pub data_fileoff: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
}

pub fn finish(input: FinishInput<'_, '_>) -> Result<()> {
    let FinishInput {
        context,
        config,
        fixups,
        mut image,
    } = input;

    relocate(RelocateInput {
        output: &mut image.out,
        sections: &image.out_secs,
        placements: context.placements,
        objects: context.objects,
        folds: context.folds,
        globals: context.globals,
        imports: &fixups.imports,
        arch: config.arch,
        optimize_hints: context.opts.optimize_hints,
    })?;
    (context.phase)("macho-relocate");

    write_unwind(UnwindInput {
        output: &mut image.out,
        sections: &image.out_secs,
        placements: context.placements,
        objects: context.objects,
        imports: &fixups.imports,
        personality_indices: context.pers_idx,
        unwind_section: fixups.unwind_sec,
        base: config.base,
    })?;
    (context.phase)("macho-unwind");

    let dyld = build_dyld(DyldInput {
        context: DyldContext {
            objects: context.objects,
            placements: context.placements,
            globals: context.globals,
            import_ordinals: context.import_ordinal,
            weak_imports: context.weak_imports,
        },
        image: DyldImage {
            output: &mut image.out,
            sections: &image.out_secs,
            data_segments: &image.data_segs,
            base: config.base,
            page: config.page,
            text_vmsize: image.text_vmsize,
            data_fileoff: image.data_fileoff,
            data_vmaddr: image.data_vmaddr,
            data_vmsize: image.data_vmsize,
        },
        fixups: DyldFixups {
            imports: &fixups.imports,
            common_symbols: &fixups.common_syms,
            local_got_rebases: &fixups.local_got_rebases,
            tlvp_rebases: &fixups.tlvp_rebases,
            tlvp_imports: &fixups.tlvp_imports,
            got_names: context.got_names,
            got_addr: fixups.got_addr,
            tlvp_addr: fixups.tlvp_addr,
        },
        mode: DyldMode {
            dylib: config.dylib,
            dynamic_executable: config.dynamic_exe,
            has_dyld: config.has_dyld,
            chained: config.chained,
            arm64e: config.arm64e,
            aliases: context.opts.aliases,
            exported_symbols: context.opts.exported_symbols,
            unexported_symbols: context.opts.unexported_symbols,
        },
    })?;
    (context.phase)("macho-blobs");

    emit(
        EmitInput {
            context: EmitContext {
                output: context.output,
                options: context.opts,
                objects: context.objects,
                dylibs: context.dylibs,
                placements: context.placements,
                globals: context.globals,
            },
            symbols: EmitSymbols {
                dyld,
                common: &fixups.common_syms,
                local_got_names: context.local_got_names,
                tlvp_names: context.tlvp_names,
                tlvp_imports: &fixups.tlvp_imports,
                stub_names: context.stub_names,
                got_names: context.got_names,
                tlvp_section: fixups.tlvp_sec,
                stubs_section: fixups.stubs_sec,
                got_section: fixups.got_sec,
            },
            image: EmitImage {
                output: image.out,
                sections: image.out_secs,
                text_sections: image.text_out,
                data_sections: image.data_out,
                section_order: image.sec_order,
                data_segments: image.data_segs,
                entry_addr: image.entry_addr,
                text_filesize: image.text_filesize,
                text_vmsize: image.text_vmsize,
                data_vmaddr: image.data_vmaddr,
                data_vmsize: image.data_vmsize,
                linkedit_fileoff: image.linkedit_fileoff,
            },
            config: EmitConfig {
                arch: config.arch,
                dylib: config.dylib,
                dynamic_executable: config.dynamic_exe,
                base: config.base,
                page: config.page,
                chained: config.chained,
                install_name: config.install_name,
                sizeofcmds: config.sizeofcmds,
                bundle: config.bundle,
                weak_dylibs: config.weak_dylib,
            },
        },
        context.phase,
    )
}
