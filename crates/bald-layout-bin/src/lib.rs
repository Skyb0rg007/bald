use bald_layout_bin_ordering as ordering;
pub mod hosted;
pub mod rebin;
use anyhow::Result;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_NOTE, SHT_RISCV_ATTRIBUTES};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId};
use bald_layout_bin_attrs::merge_riscv_attributes;
use bald_layout_bin_classify::PreClass;
use bald_layout_bin_core::bin_core;
#[cfg(test)]
use bald_layout_bin_merge_core::merge_hash2;
use bald_layout_bin_merge_core::{
    LARGE_MERGE_OFFSETS, LARGE_MERGE_SHARDS, SMALL_MERGE_OFFSETS, SMALL_MERGE_SHARDS,
};
use bald_layout_bin_merge_dedup::{PreDedup, record_and_dedup};
use bald_layout_bin_merge_finish::{MergeDedupContext, finish_merge_dedup};
use bald_layout_bin_merge_scan::scan_merge_sections_dispatch;
use bald_layout_bin_names::discarded_note;
#[cfg(test)]
use bald_layout_bin_names::{output_name, output_name_from};
use bald_layout_bin_types::{Bin, BinCore};
use bald_layout_merge_types::{FragMap, MergeRoot};
use bald_layout_placement::Deletions;
use bald_layout_script_merge as script_merge;
use bald_layout_script_types::ScriptItem;
use bald_layout_types::{MetadataLayout, MetadataSection};
use bald_resolve_types::{Definition, Resolution};
/// Binning policy needed only by the serial finishing pass.
#[derive(Clone, Copy)]
pub struct BinFinishOptions<'a> {
    pub relocatable: bool,
    pub lld: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub build_id: Option<&'a bald_args_elf::BuildId>,
    pub symbol_order: &'a [Vec<u8>],
    pub section_ordering: &'a [Vec<u8>],
    pub warn_symbol_ordering: bool,
    pub balanced_order: &'a bald_balanced_order_types::BalancedOrder,
    pub call_graph_profile_sort: bald_call_graph_types::CallGraphProfileSort,
    pub call_graph_order: &'a [bald_call_graph_types::NamedCallGraphEdge],
    pub print_symbol_order: Option<&'a std::path::Path>,
    pub section_order: &'a bald_args_elf::SectionOrder,
    pub gc_sections: bool,
    pub force_common: bool,
    pub sort_common: bald_args_elf::SortCommon,
    pub package_metadata: Option<&'a str>,
    pub memtag: bald_args_elf_formats::Memtag,
    /// `-z ibt`, `-z shstk`, `-z cet-report=` and the ISA-level requests.
    pub cet: bald_args_elf::CetOptions,
    /// The GNU x86 property space applies (x86-64 or i386 output).
    pub x86: bool,
    /// The AArch64 property space applies (`-z force-bti`, `pac-plt`, `gcs`).
    pub aarch64: bool,
    /// `--just-symbols` files, whose program properties merge too.
    pub just_symbols: &'a [String],
    /// SFrame FDE start relocation; None without merging (no SFrame, `-r`, script).
    pub sframe_relocation: Option<u32>,
    pub elf32: bool,
    /// ARM `--merge-exidx-entries` (GNU ld's default).
    pub arm_merge_exidx: bool,
}
#[derive(Clone, Copy)]
pub struct BinInputs<'a, 'link> {
    pub storage: &'link LinkStorage,
    pub output_transaction: &'a bald_output_io::OutputTransaction,
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub cache: bald_input_cache_state::CacheRecorder<'link>,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub core_options: bald_layout_bin_core::BinOptions<'a>,
    pub finish_options: BinFinishOptions<'a>,
    pub deletions: &'a Deletions,
    pub merge_roots: Option<&'a [MergeRoot]>,
}
pub fn bin_sections<'link>(
    inputs: BinInputs<'_, 'link>,
    discarded: &[Option<Vec<bool>>],
    pre: Option<PreClass<'link>>,
) -> Result<Bin<'link>> {
    let core = bin_core(
        inputs.storage,
        inputs.cache,
        inputs.files,
        discarded,
        inputs.core_options,
        inputs.deletions,
        pre,
        None,
    )?;
    bin_finish(inputs, core)
}
/// The serial binning tail, callable during the relocation scan (see BinCore).
pub fn bin_finish<'link>(inputs: BinInputs<'_, 'link>, core: BinCore<'link>) -> Result<Bin<'link>> {
    let BinInputs {
        storage,
        output_transaction,
        diagnostics,
        cache,
        files,
        resolution,
        core_options,
        finish_options: opts,
        deletions,
        merge_roots,
    } = inputs;
    let BinCore {
        mut outsecs,
        mut placements,
        mut script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        link_warnings,
        has_eh_frame,
        prescanned,
        merge_gc,
    } = core;
    let relocatable = opts.relocatable;
    let scripted = opts.script.is_some();
    let build_id = opts.build_id;
    let incremental = core_options.incremental;
    ordering::sort_init_priority(
        files,
        // A `-r` merging by name sorts the priorities it merged.
        (
            relocatable && !core_options.relocatable_merge_sections,
            scripted,
            opts.lld,
        ),
        deletions,
        &priority_inputs,
        &mut outsecs,
        &mut placements,
    );
    ordering::apply_section_ordering(
        files,
        (relocatable, scripted),
        opts.section_ordering,
        deletions,
        &mut outsecs,
        &mut placements,
        incremental,
    );
    ordering::apply_symbol_order(
        diagnostics,
        files,
        resolution,
        relocatable,
        scripted,
        if opts.lld { &mut script_plans } else { &mut [] },
        opts.symbol_order,
        opts.warn_symbol_ordering,
        deletions,
        &mut outsecs,
        &mut placements,
        incremental,
    )?;
    // Data compression must not suppress profile-guided code locality.
    if !opts.balanced_order.orders_code() {
        ordering::apply_call_graph_order(
            diagnostics,
            output_transaction,
            files,
            resolution,
            relocatable,
            scripted,
            if opts.lld { &mut script_plans } else { &mut [] },
            opts.call_graph_profile_sort,
            opts.call_graph_order,
            opts.print_symbol_order
                .filter(|_| !opts.balanced_order.enabled()),
            deletions,
            &mut outsecs,
            &mut placements,
            incremental,
        )?;
    }
    if opts.balanced_order.enabled() && !relocatable {
        anyhow::ensure!(
            opts.symbol_order.is_empty(),
            "balanced section ordering cannot be combined with a symbol-ordering file"
        );
        anyhow::ensure!(
            *opts.section_order == bald_args_elf::SectionOrder::Input,
            "balanced section ordering cannot be combined with reverse or shuffled section ordering"
        );
        let mut order = bald_balanced_order::order(bald_balanced_order::Input {
            files,
            resolution,
            placements: &placements,
            outsecs: &outsecs.secs,
            options: opts.balanced_order,
            diagnostics,
        })?;
        bald_balanced_order::placement::place(
            &mut order,
            files,
            deletions,
            &mut placements,
            &mut outsecs.secs,
            &mut script_plans,
            &link_order_inputs,
            incremental,
        )?;
        if let Some(path) = opts.print_symbol_order {
            bald_layout_bin_order::write_symbol_order(
                path,
                output_transaction,
                &order,
                files,
                resolution,
            )?;
        }
    }
    ordering::apply_section_order(
        diagnostics,
        files,
        relocatable,
        scripted
            && (!matches!(
                opts.section_order,
                bald_args_elf::SectionOrder::SortByName
                    | bald_args_elf::SectionOrder::SortByAlignment
            ) || opts
                .script
                .is_some_and(|sc| sc.only_assignments().is_none())),
        opts.section_order,
        deletions,
        &mut outsecs,
        &mut placements,
        incremental,
    );
    let link_order_targets = ordering::apply_link_order(
        diagnostics,
        files,
        deletions,
        (&link_order_inputs, &script_plans),
        &mut outsecs,
        &mut placements,
        incremental,
    );
    if !relocatable {
        let (merge, plans) = (opts.arm_merge_exidx, &mut script_plans);
        bald_arm_exidx::reserve(files, &placements, &mut outsecs.secs, plans, merge);
    }
    // --- SHF_MERGE dedup: split each mergeable section into fragments (NUL-terminated strings or fixed-size records), keep one copy of each
    // distinct fragment, and record per-input-section offset maps for symbol and relocation remapping. Sequential and in command-line order, so
    // output offsets are deterministic.
    if !opts.lld && !scripted && !relocatable {
        ordering::sort_small_data(files, deletions, &mut outsecs, &mut placements);
    }
    let mut merge: Vec<FragMap<'link>> = Vec::with_capacity(merge_inputs.len());
    let many_merge_frags;
    let merge_writes;
    {
        // The scan and content-keyed dedup normally ran off the critical path (during resolve, or the gc mark); the serial classify path runs
        // them here.
        let pd: PreDedup<'link> = match prescanned {
            Some(pd) => pd,
            None => {
                let scanned =
                    scan_merge_sections_dispatch(storage, cache.read(), files, &merge_inputs)?;
                record_and_dedup(
                    storage,
                    cache,
                    files,
                    &merge_inputs,
                    scanned,
                    core_options.naming(),
                )?
            }
        };
        let context = MergeDedupContext {
            storage,
            files,
            resolution,
            naming: core_options.naming(),
            gc_sections: opts.gc_sections,
            script: opts.script,
            merge_inputs: &merge_inputs,
            merge_roots,
        };
        (many_merge_frags, merge_writes) = match pd {
            PreDedup::Small(pd) => finish_merge_dedup::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
                pd,
                context,
                merge_gc,
                &mut outsecs,
                &mut placements,
                &mut merge,
            )?,
            PreDedup::Large(pd) => finish_merge_dedup::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                pd,
                context,
                merge_gc,
                &mut outsecs,
                &mut placements,
                &mut merge,
            )?,
        };
    }
    // --- Allocate common symbols in .bss.
    let mut common_offsets: Vec<(GlobalId, u64)> = Vec::new();
    // -r keeps commons tentative (SHN_COMMON in the output symtab); the final link allocates them.
    // `has_common` is set whenever resolution saw any COMMON, so the scan of every global runs only on links that may still hold one.
    let has_commons = (!relocatable || opts.force_common)
        && resolution.has_common
        && resolution
            .globals
            .iter()
            .any(|g| matches!(g.def, Definition::Common { .. }));
    let mut common_sec = None;
    let mut tls_commons = Vec::new();
    let mut tls_common_sec = None;
    if !resolution.has_common {
        // An absent COMMON input cannot introduce SUBALIGN padding. Keep item indices stable for the profile/shuffle ordering ranges.
        for plan in script_plans
            .iter_mut()
            .filter(|plan| plan.subalign.is_some_and(|align| align > 1))
        {
            for item in &mut plan.items {
                if matches!(item, ScriptItem::Commons { .. }) {
                    *item = ScriptItem::Advance(0);
                }
            }
        }
    }
    if has_commons {
        // `*(COMMON)` in a script names the section commons belong to; the built-in answer is `.bss`.
        let cname = match opts.script.and_then(|sc| sc.common_place()) {
            Some(bald_script_sections::Place::Into { name, .. }) => name,
            _ => b".bss",
        };
        let command = opts.script.and_then(|script| match script.common_place()? {
            bald_script_sections::Place::Into { rank, .. } => {
                bald_layout_script_types::ScriptBindings::new(Some(script)).command(rank)
            }
            bald_script_sections::Place::Discard => None,
        });
        let bss = match command {
            Some(command) => {
                outsecs.get_script_sec(cname, SHF_ALLOC | SHF_WRITE, SHT_NOBITS, command)
            }
            None => outsecs.get_sec(cname, SHF_ALLOC | SHF_WRITE, SHT_NOBITS),
        };
        outsecs.secs[bss].flags |= SHF_ALLOC | SHF_WRITE;
        if let Some(description) = opts.script.and_then(|script| {
            bald_layout_script_types::output_description(script, &outsecs.secs[bss])
        }) {
            bald_layout_script_flags::apply(&mut outsecs.secs[bss], description, false, opts.lld);
        }
        common_sec = Some(bss);
        // In a script-planned section the commons are a block the replay reserves: their offsets are relative to it, and rebased once the
        // section's body has been laid out at a real address. `--sort-common` groups allocation by alignment to reduce padding.
        let mut commons: Vec<(GlobalId, u64, u64)> = resolution
            .globals
            .iter()
            .enumerate()
            .filter_map(|(gidx, g)| {
                let Definition::Common { size, align } = g.def else {
                    return None;
                };
                let common = (GlobalId::from_usize_unchecked(gidx), size, align);
                if g.tls & bald_resolve_types::TLS_COMMON == 0 {
                    return Some(common);
                }
                tls_commons.push(common);
                None
            })
            .collect();
        match opts.sort_common {
            bald_args_elf::SortCommon::None => {}
            bald_args_elf::SortCommon::Ascending => commons.sort_by_key(|&(_, _, align)| align),
            bald_args_elf::SortCommon::Descending => {
                commons.sort_by_key(|&(_, _, align)| std::cmp::Reverse(align));
            }
        }
        if let Some(plan) = script_plans.iter_mut().find(|p| p.out_sec == bss) {
            let mut size = 0u64;
            let mut align = 1u64;
            for &(gidx, csize, calign) in &commons {
                align = align.max(calign);
                size = align_up(size, calign);
                common_offsets.push((gidx, size));
                size += csize;
            }
            outsecs.secs[bss].align = outsecs.secs[bss].align.max(plan.subalign.unwrap_or(align));
            // Script ordering reserved the first matching COMMON command's
            // position before allocation knew the block's size and alignment.
            if let Some(item) = plan
                .items
                .iter_mut()
                .find(|i| matches!(i, ScriptItem::Commons { .. }))
            {
                *item = ScriptItem::Commons { align, size };
            } else {
                // No explicit COMMON command: retain the default tail placement.
                plan.items.push(ScriptItem::Commons { align, size });
            }
        } else {
            for &(gidx, size, align) in &commons {
                let osec = &mut outsecs.secs[bss];
                osec.align = osec.align.max(align);
                osec.size = align_up(osec.size, align);
                common_offsets.push((gidx, osec.size));
                osec.size += size;
            }
        }
    }
    if !tls_commons.is_empty() {
        let flags = SHF_ALLOC | SHF_WRITE | bald_elf_types::SHF_TLS;
        let place = opts
            .script
            .and_then(|sc| sc.place(sc.linker_file(), b".tcommon", flags));
        let (name, command) = match place {
            Some(bald_script_sections::Place::Into { name, rank, .. }) => (
                name,
                bald_layout_script_types::ScriptBindings::new(opts.script).command(rank),
            ),
            _ => (b".tbss".as_slice(), None),
        };
        let sec = match command {
            Some(c) => outsecs.get_script_sec(name, flags, SHT_NOBITS, c),
            None => outsecs.get_sec(name, flags, SHT_NOBITS),
        };
        tls_common_sec = Some(sec);
        let (mut bytes, mut alignment) = (0, 1);
        for (id, size, align) in tls_commons {
            alignment = alignment.max(align);
            bytes = align_up(bytes, align);
            common_offsets.push((id, bytes));
            bytes += size;
        }
        let osec = &mut outsecs.secs[sec];
        osec.flags |= flags;
        osec.align = osec.align.max(alignment);
        osec.size = align_up(osec.size, alignment) + bytes;
        if let Some(plan) = script_plans.iter_mut().find(|p| p.out_sec == sec) {
            plan.items
                .push(ScriptItem::Align(plan.subalign.unwrap_or(alignment)));
            plan.items.push(ScriptItem::Advance(bytes));
        }
    }
    // Before the linker's own notes take their sizes.
    let hosted = if relocatable {
        Vec::new()
    } else if scripted {
        hosted::clear_own(&mut outsecs, &script_plans);
        Vec::new()
    } else {
        hosted::set_aside(&mut outsecs)
    };
    let gnu_properties = bald_gnu_properties::merge(
        diagnostics,
        files,
        &property_inputs,
        opts.just_symbols,
        opts.cet,
        bald_gnu_properties::Target::new(opts.x86, opts.aarch64, opts.lld),
    )?;
    // `.riscv.attributes` is a nested, length-delimited format. Raw
    // concatenation is invalid, and keeping the first input understates the
    // ISA required by later objects, so rebuild one file-scope superset.
    // AArch64's, read for the program property, would otherwise claim the
    // first input's features for the whole output.
    let riscv_attributes = if riscv_attribute_inputs.is_empty() {
        None
    } else {
        let first = riscv_attribute_inputs[0];
        let machine = files[first.file().index()].e_machine;
        let (attributes, name) = if machine == bald_elf_types::EM_AARCH64 {
            // Only the feature bits are understood: they are rebuilt from the
            // merged property, as GNU ld writes its merge of them.
            let big = files[first.file().index()].big_endian;
            let merged = bald_gnu_properties::aarch64_attributes(&gnu_properties, big);
            (merged, b".ARM.attributes".as_slice())
        } else if machine == bald_elf_types::EM_ARM {
            let merged = bald_arm_attributes::merge_attributes(files, &riscv_attribute_inputs, |name, error| { if opts.lld { diagnostics.warn(format_args!("{name}: invalid .ARM.attributes: {error}")); } })?;
            (merged, b".ARM.attributes".as_slice())
        } else if matches!(machine, bald_elf_types::EM_PPC | bald_elf_types::EM_PPC64) {
            let merged = bald_ppc32_attributes::merge_attributes(files, &riscv_attribute_inputs, |name, error| { if opts.lld { diagnostics.warn(format_args!("{name}: invalid .gnu.attributes: {error}")); } })?;
            (merged, b".gnu.attributes".as_slice())
        } else {
            let merged = merge_riscv_attributes(files, &riscv_attribute_inputs, opts.lld, |name, error| { if opts.lld { diagnostics.warn(format_args!("{name}: invalid .riscv.attributes: {error}")); } })?;
            (merged, b".riscv.attributes".as_slice())
        };
        // SHT_GNU_ATTRIBUTES, or the processor-specific type both others use.
        let sh_type = if name == b".gnu.attributes" {
            0x6fff_fff5
        } else {
            SHT_RISCV_ATTRIBUTES
        };
        let sec = outsecs.get_sec(name, 0, sh_type);
        let osec = &mut outsecs.secs[sec];
        osec.flags = bald_layout_bin_names::attribute_flags(&script_plans, sec, osec.flags);
        osec.set_metadata_alignment(1);
        osec.size = attributes.len() as u64;
        Some(MetadataSection::new(sec, attributes))
    };
    let gnu_property =
        if gnu_properties.is_empty() || discarded_note(opts.script, b".note.gnu.property") {
            None
        } else {
            let note_type = bald_layout_bin_names::property_type(files, &property_inputs);
            let s = outsecs.get_sec(b".note.gnu.property", SHF_ALLOC, note_type);
            let osec = &mut outsecs.secs[s];
            osec.sh_type = note_type;
            let align = if opts.elf32 { 4 } else { 8 };
            osec.set_metadata_alignment(align);
            let size = gnu_properties
                .iter()
                .map(|p| p.encoded_size(opts.elf32))
                .sum::<u64>();
            osec.size = 16 + size;
            Some(MetadataSection::new(s, gnu_properties))
        };
    let sframe = bald_layout_bin_sframe::merge(
        diagnostics,
        files,
        &mut placements,
        &mut outsecs,
        opts.sframe_relocation,
    )?;
    // --- Build-ID note: fixed-size synthetic note whose descriptor is
    // filled with a content hash after the output is written.
    // A script's `/DISCARD/` takes the linker's notes too; ld then warns
    // that the build ID is not written.
    let discarded = |name: &[u8]| {
        opts.script.and_then(|sc| sc.claim_linker_made(name))
            == Some(bald_script_sections::Place::Discard)
    };
    let build_id = build_id.filter(|_| {
        let gone = discarded(b".note.gnu.build-id");
        if gone {
            diagnostics.warn(format_args!(
                ".note.gnu.build-id section discarded, --build-id ignored"
            ));
        }
        !gone
    });
    let build_id = if let Some(bid) = build_id {
        let s = outsecs.get_sec(b".note.gnu.build-id", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs.secs[s];
        osec.set_metadata_alignment(4);
        // namesz(4) descsz(4) type(4) + "GNU\0"(4) + the descriptor, whose
        // descriptor uses its exact size, including an odd-length literal ID.
        osec.size = 16 + bid.len() as u64;
        Some(MetadataSection::new(s, bid.clone()))
    } else {
        None
    };
    // --- Package metadata: the distribution's JSON, verbatim, in the note
    // a crash handler reads out of the core dump.
    let package = opts
        .package_metadata
        .filter(|_| !discarded(b".note.package"))
        .map(|json| {
            let s = outsecs.get_sec(b".note.package", SHF_ALLOC, SHT_NOTE);
            let osec = &mut outsecs.secs[s];
            osec.set_metadata_alignment(4);
            // namesz/descsz/type + "FDO\0" + the JSON with its terminator.
            osec.size = 16 + align_up(json.len() as u64 + 1, 4);
            MetadataSection::new(s, json.to_owned())
        });
    // --- Android's memory-tagging note: four bytes telling the loader which
    // mode to run this program in, and whether to tag the heap and stack.
    // LLD 23 writes it only into an AArch64 image.
    let memtag = opts
        .memtag
        .note_bits(opts.aarch64 && !relocatable)
        .filter(|_| !discarded(b".note.android.memtag"))
        .map(|bits| {
            let s = outsecs.get_sec(b".note.android.memtag", SHF_ALLOC, SHT_NOTE);
            let osec = &mut outsecs.secs[s];
            osec.set_metadata_alignment(4);
            // namesz/descsz/type + "Android\0" + the four-byte descriptor.
            osec.size = 12 + 8 + 4;
            MetadataSection::new(s, bits)
        });
    let metadata = MetadataLayout {
        build_id,
        package,
        memtag,
        landing_pads: gnu_property.as_ref().is_some_and(|note| {
            let (kind, bit) = if opts.aarch64 {
                (
                    bald_aarch64_encoding::GNU_PROPERTY_AARCH64_FEATURE_1_AND,
                    bald_aarch64_encoding::GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
                )
            } else if opts.x86 {
                (
                    bald_elf_types::GNU_PROPERTY_X86_FEATURE_1_AND,
                    bald_elf_types::GNU_PROPERTY_X86_FEATURE_1_IBT,
                )
            } else {
                return false;
            };
            note.value
                .iter()
                .any(|property| property.kind == kind && property.value & bit != 0)
        }),
        gnu_property,
        riscv_attributes,
        sframe,
    };
    bald_layout_bin_names::mark_metadata_storage(&metadata, &mut script_plans, &mut outsecs.secs);
    if script_plans
        .iter()
        .any(|plan| plan.input_policy & (16 | 64) != 0)
    {
        bald_layout_script_input_order::order(
            &mut script_plans,
            files,
            &bald_layout_bin_script::linker_made(&outsecs.secs),
            &mut outsecs.secs,
        )?;
    }
    if !relocatable {
        ordering::section_order::apply(files, opts.section_ordering, &mut script_plans);
    }
    let pending = script_merge::plan(
        storage,
        files,
        &mut outsecs.secs,
        &mut script_plans,
        &mut placements,
        merge.len(),
        opts.script.filter(|_| !relocatable),
    )?;
    let own = hosted::own_contents(&outsecs, &script_plans);
    let rebase_commons = opts.script.is_none_or(|sc| sc.insert().is_some())
        && common_sec.is_none_or(|section| outsecs.secs[section].flags & SHF_ALLOC != 0);
    let replayed = bald_layout_bin_script::replay_all(
        &script_plans,
        &mut outsecs.secs,
        &mut placements,
        &mut common_offsets,
        rebase_commons,
    )?;
    if metadata.riscv_attributes.is_some() {
        bald_layout_script_pass::initialize_attribute_hosts(
            &mut script_plans,
            &mut outsecs.secs,
            &own,
            opts.script,
        )?;
    }
    hosted::restore_own(&mut outsecs, own);
    let (mut merge, mut merge_inputs, mut merge_writes) = (merge, merge_inputs, merge_writes);
    let script_merge = script_merge::finish(
        storage,
        pending,
        &replayed.merged,
        &outsecs.secs,
        &mut merge,
        &mut merge_inputs,
        &mut merge_writes,
    )?;
    if metadata.gnu_property.is_none() && !property_inputs.is_empty() {
        bald_layout_bin_names::clear_absent_property_storage(&script_plans, &mut outsecs.secs);
    }
    Ok(Bin {
        outsecs,
        placements,
        script_plans,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        tls_common_sec,
        link_order_targets,
        script_merge,
        script_aux: replayed.dots.into(),
        script_data: replayed.data,
        script_fills: replayed.fills,
        metadata,
        stack_exec,
        link_warnings,
        has_eh_frame,
        hosted,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn output_name_dispatch_preserves_prefix_rules() {
        let cases: &[(&[u8], &[u8])] = &[
            (b".text", b".text"),
            (b".text.hot", b".text"),
            (b".tbss.foo", b".tbss"),
            (b".tdata.foo", b".tdata"),
            (b".data.rel.ro", b".data.rel.ro"),
            (b".data.rel.ro.local", b".data.rel.ro"),
            (b".data.foo", b".data"),
            (b".rodata.str1.1", b".rodata"),
            (b".bss.foo", b".bss"),
            (b".init_array.101", b".init_array"),
            (b".fini_array.101", b".fini_array"),
            (b".preinit_array.01000", b".preinit_array"),
            (b".gcc_except_table.foo", b".gcc_except_table"),
            (b".ldata.foo", b".ldata"),
            (b".lrodata.foo", b".lrodata"),
            (b".lbss.foo", b".lbss"),
            (b".gnu.linkonce.t.foo", b".text"),
            (b".gnu.linkonce.wi.foo", b".debug_info"),
            (b".debug_info", b".debug_info"),
            (b".textual", b".textual"),
            (b"", b""),
        ];
        for &(input, expected) in cases {
            assert_eq!(output_name(input), expected, "{input:?}");
        }
        assert_eq!(
            output_name_from("ordinary.o", b".ctors.101"),
            b".init_array"
        );
        assert_eq!(
            output_name_from("ordinary.o", b".dtors.101"),
            b".fini_array"
        );
        assert_eq!(output_name_from("crtbegin.o", b".ctors"), b".ctors");
        assert_eq!(output_name_from("lib.a(crtendS.o)", b".dtors"), b".dtors");
    }
    #[test]
    fn second_merge_hash_covers_full_range() {
        // Giant links identify duplicates by hash, so every byte must matter.
        for len in 1..=512 {
            let original: Vec<u8> = (0..len).map(|i| (i * 37 + len * 11) as u8).collect();
            let hash = merge_hash2(&original);
            let mut other = original.clone();
            for pos in [0, len / 2, len - 1] {
                other[pos] ^= 1;
                assert_ne!(merge_hash2(&other), hash, "length {len}, byte {pos}");
                other[pos] ^= 1;
            }
            assert_ne!(merge_hash2(&original[..len - 1]), hash, "length {len}");
        }
    }
}
