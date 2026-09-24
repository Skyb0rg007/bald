//! Final layout assembly after sections and symbol tables are assigned.

use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

use bald_elf::Arch;
use bald_elf_abi::Sym;
use bald_input_types::{FileRef, InputSymbolId, SectionFold, SymbolValue};
use bald_layout_assign_state::{
    PreparedImage, PreparedLayout, PreparedScript, PreparedSections, PreparedSynthetic,
};
use bald_layout_assign_symbols::section_sym_value;
use bald_layout_placement::Deletions;
use bald_layout_types::DynamicState;
use bald_layout_types::GotTarget;
use bald_layout_types::ImageLayout;
use bald_layout_types::Layout;
use bald_layout_types::NoteSegment;
use bald_layout_types::OutputRelocationSection;
use bald_layout_types::RelocationLayout;
use bald_layout_types::ScriptLayout;
use bald_layout_types::SectionLayout;
use bald_layout_types::SymChunk;
use bald_layout_types::SymbolLayout;
use bald_layout_types::SymtabPlan;
use bald_layout_types::SyntheticLayout;
use bald_layout_types::TargetLayout;
use bald_resolve_types::Resolution;

/// Final ELF metadata policy. Keeping this value local to final assembly
/// prevents symbol-assignment code from depending on the root option bag.
#[derive(Clone, Copy)]
pub struct FinishOptions<'a> {
    pub arch: Arch,
    pub entry: &'a str,
    pub pie: bool,
    pub shared: bool,
    pub e_flags: u32,
    pub gnu_osabi: bool,
    pub no_section_headers: bool,
    pub stack_size: Option<u64>,
    pub android_relr_tags: bool,
    pub gnu_unique: bool,
}

pub struct FinishInputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub options: FinishOptions<'a>,
    pub deletions: Deletions,
    pub folds: &'a [SectionFold],
    pub prepared: PreparedLayout<'link>,
    pub local_chunks: Vec<SymChunk<'link>>,
    pub global_syms: Vec<(Sym, &'link [u8])>,
    pub local_idxs: Vec<&'link [u32]>,
    pub global_origins: Vec<Option<InputSymbolId>>,
    pub emit_relocs: Vec<OutputRelocationSection>,
    pub values: Vec<&'link [SymbolValue]>,
    pub merge_sym: Vec<&'link [bool]>,
    pub gp_addr: Option<u64>,
}

pub fn finish<'link>(inputs: FinishInputs<'_, 'link>) -> Result<Layout<'link>> {
    let FinishInputs {
        files,
        resolution,
        options: opts,
        deletions,
        folds,
        prepared,
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
        emit_relocs,
        values,
        merge_sym,
        gp_addr,
    } = inputs;
    let PreparedLayout {
        sections:
            PreparedSections {
                outsecs,
                placements,
                merge,
                merge_inputs,
                merge_writes,
                many_merge_frags,
                link_order_targets,
                link_warnings,
                order,
            },
        metadata,
        synthetic:
            PreparedSynthetic {
                got,
                iplt,
                abs64_sites,
                global_flags,
                dyn_info,
                ifunc_sections,
                eh,
                eh_sec,
                eh_hdr_sec,
                got_sec,
                got_addr,
                got_base,
                iplt_addr,
                igot_addr,
                tls,
                tp_addr,
            },
        image:
            PreparedImage {
                base,
                page,
                note_groups,
                one_segment,
                phnum,
                spare_program_headers,
                segments,
                file_data_end,
                relro_addr,
                relro_offset,
                relro_size,
                stack_exec,
                filler,
            },
        script:
            PreparedScript {
                script_writes,
                script_phdrs,
                script_regions,
            },
    } = prepared;
    let FinishOptions {
        arch,
        entry,
        pie,
        shared,
        ..
    } = opts;
    let pic = pie || shared;
    let symtab = SymtabPlan {
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
    };

    // Raw resolver addresses for the IRELATIVE records (the canonical
    // values above point at the stubs, deliberately).
    let iplt_resolvers: Vec<u64> = iplt
        .keys
        .iter()
        .map(|key| -> Result<u64> {
            let origin = match *key {
                GotTarget::Global(gidx) => match resolution.globals[gidx.index()].def {
                    bald_resolve_types::Definition::Section(origin) => origin,
                    _ => {
                        return Err(bald_error::internal("ifunc symbol without a definition"));
                    }
                },
                GotTarget::Local(file, sym) => InputSymbolId::new(file, sym),
            };
            let obj = &files[origin.file.index()];
            let placed = obj.sym_real_section(origin.sym.index()).and_then(|x| {
                placements[origin.file.index()]
                    .get(x.index())
                    .map(|p| (x, p))
            });
            section_sym_value(obj, origin, placed, &outsecs, &merge, &deletions)
        })
        .collect::<Result<_>>()?;

    let entry_addr = match resolution.lookup(entry.as_bytes()) {
        Some(g) => g
            .value
            .get()
            .with_context(|| format!("entry symbol {entry} is not defined"))?,
        // A shared library has no entry point; an executable requires one.
        None if shared => 0,
        None => {
            return Err(bald_error::invalid_invocation(format!(
                "entry symbol {entry} is not defined"
            )));
        }
    };

    // Flatten the GOT's per-global `Addr` offsets into a gidx-indexed table so
    // the apply pass resolves the common GOTPCREL-slot case with an indexed
    // load rather than re-hashing a `GotEntry` per relocation.
    let got_addr_off_global = got
        .global_addr_offsets(resolution.globals.len())
        .context("GOT address offsets exceed their compact representation")?;

    // Now that every section has an address, each run of notes becomes the
    // segment that makes it reachable.
    let note_segs: Vec<NoteSegment> = note_groups
        .iter()
        .map(|&(first, last)| {
            let start = &outsecs[order[first].index()];
            let end = &outsecs[order[last].index()];
            NoteSegment::new(
                start.offset,
                start.addr,
                end.addr + end.size - start.addr,
                start.align.max(1),
            )
        })
        .collect();
    Ok(Layout {
        target: TargetLayout {
            arch,
            // GNU ld states the float ABI the merged attributes describe.
            e_flags: match (arch, &metadata.riscv_attributes) {
                (bald_elf::Arch::Arm | bald_elf::Arch::ArmBe, Some(attributes)) => {
                    let big = arch.big_endian();
                    bald_arm_attributes::output_eflags(opts.e_flags, &attributes.value, big)?
                }
                _ => opts.e_flags,
            },
            gnu_osabi: opts.gnu_osabi,
        },
        script: ScriptLayout {
            script_writes,
            script_regions,
            script_phdrs,
        },
        sections: SectionLayout {
            outsecs,
            order,
            placements,
            icf_folded: folds.iter().map(|fold| fold.removed()).collect(),
            merge,
            merge_inputs,
            merge_writes,
            many_merge_frags,
            link_order_targets,
            link_warnings,
        },
        synthetic: SyntheticLayout {
            got,
            got_sec,
            got_addr,
            got_base,
            got_addr_off_global,
            eh,
            eh_sec,
            eh_hdr_sec,
            iplt,
            iplt_addr,
            igot_addr,
            iplt_resolvers,
            ifunc_sections,
            tls,
            tp_addr,
            gp_addr,
        },
        dynamic: DynamicState {
            info: dyn_info,
            relro_addr,
            relro_offset,
            relro_size,
            shared,
            is_pie_exe: pie && !shared,
            android_relr_tags: opts.android_relr_tags,
            gnu_unique: opts.gnu_unique,
        },
        relocations: RelocationLayout {
            emit_relocs,
            abs64_sites,
            global_flags,
            deletions,
            veneers: Vec::new(),
            veneer_route: Default::default(),
            erratum_patches: Vec::new(),
            branch_routes: FxHashMap::default(),
            x86_jump_flips: FxHashMap::default(),
        },
        image: ImageLayout {
            segments,
            base,
            page,
            // `pie` here means "base-0 ET_DYN needing RELATIVE relocs" — true for
            // both a PIE executable and a shared library.
            pie: pic,
            file_data_end,
            phnum,
            spare_program_headers,
            entry_addr,
            stack_exec,
            note_segs,
            no_section_headers: opts.no_section_headers,
            stack_size: opts.stack_size.unwrap_or(0),
            load_align: if one_segment { 1 } else { page },
            filler,
        },
        symbols: SymbolLayout {
            values,
            symtab,
            merge_sym,
        },
        metadata,
    })
}
