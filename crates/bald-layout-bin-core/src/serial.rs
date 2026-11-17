use crate::BinOptions;
use anyhow::{Context, Result, bail};
use bald_arithmetic::checked_align_up_pow2 as align_up;
use bald_elf_types::{SHF_EXCLUDE, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHT_GROUP, SHT_NOBITS, SHT_PROGBITS};
use bald_input_policy::{is_linker_ir_section, warnings::Sections as WarningSections};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_classify::dropped_final_metadata;
use bald_layout_bin_names::{
    SectionDisposition, decompressed_debug_suffix, incremental_pad_eligible, incremental_slot, is_eh_frame_section,
    is_gnu_property_section, is_riscv_attributes_section, merge_class_name, named_by_default_script,
    orphan_output_name, scripted_orphan_name, section_disposition_in,
};
use bald_layout_bin_script::{Contrib, ContribRank, apply_script_order};
use bald_layout_bin_types::BinCore;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_script_types::OutSecs;
use bald_layout_types::LinkWarning;
use bald_merge_eligibility::is_mergeable;
#[inline(always)]
pub(super) fn bin<'link, const COMMON: bool>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
) -> Result<BinCore<'link>> {
    // Ordinary serial links have no routing branch in the section loop.
    if opts.fragment.is_some() {
        bin_impl::<COMMON, true>(storage, files, discarded, opts, deletions)
    } else {
        bin_impl::<COMMON, false>(storage, files, discarded, opts, deletions)
    }
}
fn bin_impl<'link, const COMMON: bool, const ROUTING: bool>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
) -> Result<BinCore<'link>> {
    let strip_debug = opts.debug;
    let execstack = opts.notes.execstack();
    let relocatable = opts.mode.relocatable();
    let execstack = if relocatable && !opts.mode.lld() {
        files.iter().filter_map(|obj| obj.section_features.stack_note()).any(|exec| exec).then_some(true).or(execstack)
    } else {
        execstack
    };
    let script = opts.script;
    let orphan_classes = script.map(|sc| bald_layout_script_flags::orphans::Classes::new(sc, files, discarded));
    let naming = opts.naming();
    let mut outsecs = OutSecs {
        append_descriptions: opts.script.is_some_and(|s| (s.default_precedes || s.insert().is_some()) && !s.lld),
        ..Default::default()
    };
    let mut mbind = bald_layout_mbind::Groups::default();
    let bindings = bald_layout_script_types::ScriptBindings::new(opts.script);
    let mut merge_inputs = Vec::new();
    let mut property_inputs = Vec::new();
    let mut riscv_attribute_inputs = Vec::new();
    let mut priority_inputs = Vec::new();
    let mut link_order_inputs = Vec::new();
    let mut partial_secs = bald_layout_partial_sections::Sections::default();
    let mut link_order_secs = rustc_hash::FxHashMap::default();
    let mut link_warnings = Vec::new();
    let mut contribs: Vec<Contrib<'link>> = Vec::new();
    let stack_exec = execstack.unwrap_or_else(|| {
        files.iter().any(|obj| {
            obj.sections.iter().any(|s| {
                s.sh_type == SHT_PROGBITS
                    && s.sh_flags & SHF_EXECINSTR != 0
                    && obj.section_name(s) == b".note.GNU-stack"
            })
        })
    });
    let mut placements = Vec::with_capacity(files.len());
    let mut has_eh_frame = false;
    let mut gnu_text_groups = if !opts.mode.lld() && bald_layout_bin_classify::gnu_text::assignment_layout(script) {
        bald_layout_bin_classify::gnu_text::DEFERRED
    } else {
        0
    };
    for (file_idx, obj) in files.iter().enumerate() {
        let warnings = WarningSections::for_input(obj.name_flags.gnu_warnings(), opts.mode.lld());
        let file_placements =
            storage.with_arena(|arena| arena.slice(obj.sections.len(), Placement { out_sec: DROPPED, offset: 0 }));
        let comdat_mask = discarded[file_idx].as_deref();
        let mut group_member = vec![false; obj.sections.len()];
        if opts.mode.preserves_groups() {
            for (gsec, _) in obj.sections.iter().enumerate().filter(|(_, shdr)| shdr.sh_type == SHT_GROUP) {
                let content = obj.group_content(storage, gsec)?;
                let survives = !content.members.iter().any(|&m| comdat_mask.is_some_and(|msk| msk[m.index()]));
                if survives {
                    for &m in content.members {
                        group_member[m.index()] = true;
                    }
                }
            }
        }
        let deferred = |&i: &usize| relocatable && obj.sections[i].sh_flags & SHF_LINK_ORDER != 0;
        let count = obj.sections.len();
        for shndx in (0..count).filter(|i| !deferred(i)).chain((0..count).filter(deferred)) {
            let shdr = &obj.sections[shndx];
            let comdat_dropped = comdat_mask.is_some_and(|m| m[shndx]);
            if !obj.sec_class[shndx].named()
                || comdat_dropped
                || relocatable && opts.mode.lld() && shdr.sh_type == 0x6fff_4c0c
                || !relocatable && dropped_final_metadata(obj, shndx, opts.mode.lld())?
            {
                continue;
            }
            if bald_elf_section_contracts::discard_build_id(obj, shndx, relocatable && !opts.mode.lld()) {
                continue;
            }
            let raw_name = obj.section_name(shdr);
            let in_name = match decompressed_debug_suffix(obj, shndx, raw_name) {
                Some(suffix) => {
                    let renamed = [b".debug_", suffix].concat();
                    storage.retain(renamed).as_slice()
                }
                None => raw_name,
            };
            if naming.discarded(obj, in_name) {
                continue;
            }
            let disposition = section_disposition_in(shdr, in_name, strip_debug, warnings);
            match disposition {
                SectionDisposition::Placed => {}
                SectionDisposition::LinkWarning(symbol) => {
                    link_warnings.push(LinkWarning { symbol, text: obj.section_bytes(shndx)? });
                    if !relocatable && !(opts.mode.shared() && shdr.sh_flags & SHF_EXCLUDE == 0) {
                        continue;
                    }
                }
                SectionDisposition::Dropped => {
                    if !bald_layout_bin_names::explicit_stack_note(script, obj, shndx, naming.lld)
                        && !(relocatable
                            && (is_linker_ir_section(in_name)
                                || shdr.sh_flags & SHF_EXCLUDE != 0
                                    && !(strip_debug == bald_layout_bin_names::DebugOutput::Strip
                                        && bald_layout_bin_names::gnu_debugging_section(in_name))
                                || in_name.starts_with(b".gnu.warning.")))
                    {
                        continue;
                    }
                }
            }
            let script_place = bald_layout_bin_classify::script_placement::<COMMON>(script, obj, shndx, in_name)?;
            if script_place == Some(bald_script_sections::Place::Discard) {
                continue;
            }
            let ordered = if ROUTING {
                script_place
                    .is_none()
                    .then(|| {
                        bald_layout_input_placement::ordering_fragment_name(opts.fragment, obj, in_name, shdr.sh_flags)
                    })
                    .flatten()
            } else {
                None
            };
            if (!relocatable || opts.mode.lld() && !group_member[shndx])
                && ordered.is_none()
                && naming.merge_sections
                && !(opts.mode.lld()
                    && (opts.orphan_policy.unique()
                        || opts.unique.as_ref().is_some_and(|pattern| pattern.matches(in_name))))
                && (script_place, naming.replacing_script) == (None, false)
                && shdr.sh_flags & SHF_MERGE != 0
                && is_mergeable(shdr, obj.section_bytes(shndx)?, !obj.relas_for(shndx)?.is_empty())
            {
                merge_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                file_placements[shndx] = Placement { out_sec: MERGE_SEC, offset: 0 };
                continue;
            }
            if is_gnu_property_section(in_name) {
                property_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                continue;
            }
            if is_riscv_attributes_section(in_name, obj.e_machine) {
                riscv_attribute_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                continue;
            }
            if !relocatable && is_eh_frame_section(in_name) {
                file_placements[shndx] = Placement { out_sec: EH_FRAME_SEC, offset: 0 };
                has_eh_frame = true;
                continue;
            }
            let mut name = if let Some(name) = ordered {
                name
            } else if !relocatable {
                scripted_orphan_name(obj, in_name, shdr, naming)
            } else if !opts.relocatable_merge_sections {
                if !opts.mode.lld()
                    && (in_name == b".stub"
                        || in_name.starts_with(b".gnu_extab") && shdr.sh_flags & bald_elf_types::SHF_WRITE == 0)
                {
                    bald_layout_default_names::gnu_extra_output_name(in_name)
                } else {
                    in_name
                }
            } else if shdr.sh_flags & SHF_MERGE != 0 {
                merge_class_name(storage, in_name, shdr.sh_flags, shdr.sh_entsize, shdr.sh_addralign)
            } else {
                orphan_output_name(obj.name, in_name, false, opts.mode.lld())
            };
            if !relocatable && !opts.mode.lld() && script.is_none() && name == b".text" {
                let group = bald_layout_default_names::text_group(in_name);
                if group < 5 {
                    gnu_text_groups |= 1u8 << group;
                }
            }
            let mut rank = ContribRank::ORPHAN;
            if let Some(bald_script_sections::Place::Into { name: into, rank: r, .. }) =
                script_place.filter(|_| !group_member[shndx] || opts.mode.lld())
            {
                name = into;
                rank = ContribRank::named(r)?;
            }
            if (!relocatable || opts.relocatable_merge_sections)
                && script.is_none_or(|script| !script.owns_init_priority())
                && script_place.is_none()
            {
                let init_name =
                    if !relocatable { name } else { orphan_output_name(obj.name, in_name, false, opts.mode.lld()) };
                if matches!(init_name, b".init_array" | b".fini_array")
                    || opts.mode.lld() && matches!(init_name, b".ctors" | b".dtors")
                {
                    priority_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                }
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
            }
            let orphan = || {
                if script.is_some_and(|script| script.owns_addresses()) {
                    script_place.is_none()
                } else {
                    script_place.is_none()
                        && (opts.mode.lld()
                            || !if relocatable {
                                bald_layout_bin_names::named_by_relocatable_script(in_name, obj.e_machine)
                            } else {
                                named_by_default_script(in_name)
                                    || bald_layout_default_names::emulation_named(in_name, obj.e_machine)
                            })
                }
            };
            let unique = (group_member[shndx] && rank.spec().is_none())
                || (opts.orphan_policy.unique() && orphan())
                || opts.unique.as_ref().is_some_and(|p| p.matches(in_name));
            if !opts.mode.lld() && opts.unique.as_ref().is_some_and(|p| p.matches(in_name)) {
                rank = ContribRank::ORPHAN;
            }
            let linked = (deferred(&shndx) && rank.spec().is_none())
                .then(|| file_placements.get(shdr.sh_link as usize)?.out_sec.output_section())
                .flatten();
            let idx = if !opts.mode.lld() && shdr.sh_flags & bald_layout_mbind::FLAG != 0 {
                mbind.section(
                    &mut outsecs,
                    name,
                    shdr,
                    rank.spec().and_then(|spec| bindings.command(spec)),
                    (unique, relocatable, linked),
                )?
            } else if unique {
                let unique_name = if opts.mode.lld() { name } else { in_name };
                let id = outsecs.add_unique(unique_name, shdr.sh_flags, shdr.sh_type);
                if unique_name.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                    && unique_name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    outsecs.by_name.entry(unique_name.into()).or_insert(id);
                }
                id
            } else if let Some(target) = linked {
                *link_order_secs
                    .entry((name, target))
                    .or_insert_with(|| outsecs.add_another(name, shdr.sh_flags, shdr.sh_type))
            } else {
                match rank.spec().and_then(|spec| bindings.command(spec)) {
                    Some(command) => outsecs.get_script_sec(name, shdr.sh_flags, shdr.sh_type, command),
                    None if relocatable && !opts.mode.lld() => {
                        partial_secs.section(&mut outsecs, name, shdr.sh_flags, shdr.sh_type)
                    }
                    None => match &orphan_classes {
                        Some(classes) => {
                            classes.section(&mut outsecs, name, shdr.sh_flags, shdr.sh_type, opts.mode.lld())
                        }
                        None if !opts.mode.lld() => outsecs.get_default_sec(name, shdr.sh_flags, shdr.sh_type),
                        None => outsecs.get_sec_for(name, shdr.sh_flags, shdr.sh_type, true),
                    },
                }
            };
            let osec = &mut outsecs.secs[idx];
            if (osec.flags ^ shdr.sh_flags) & bald_elf_types::SHF_TLS != 0 && osec.inputs.any() {
                return Err(bald_elf_section_contracts::tls_mismatch(&osec.name));
            }
            bald_layout_bin_types::flags::add(
                osec,
                shdr.sh_flags,
                shdr.sh_entsize,
                obj.e_machine,
                relocatable,
                opts.mode.lld(),
            );
            if osec.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                osec.sh_type = shdr.sh_type;
            }
            let (sec_size, align) = obj.section_geometry(shndx);
            let sec_size = sec_size - deletions.total(InputSectionId::from_usize_unchecked(file_idx, shndx));
            if !align.is_power_of_two() {
                bail!("{}: section alignment {} is not a power of two", obj.name, align);
            }
            osec.align = osec.align.max(align);
            osec.size = align_up(osec.size, align).context("output section alignment overflows u64")?;
            file_placements[shndx] = Placement { out_sec: idx.into(), offset: osec.size };
            let advance = if opts.incremental && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, &osec.name) {
                incremental_slot(sec_size)
            } else {
                sec_size
            };
            osec.size = osec.size.checked_add(advance).context("output section size overflows u64")?;
            if script.is_some() {
                contribs.push(Contrib {
                    out_sec: idx,
                    rank,
                    name: in_name,
                    section: InputSectionId::from_usize_unchecked(file_idx, shndx),
                    align,
                    advance,
                });
            }
        }
        placements.push(file_placements);
    }
    let script_plans = match script {
        Some(sc) => apply_script_order(
            sc,
            &mut outsecs,
            &contribs,
            opts.page_size,
            files,
            &link_order_inputs,
            (
                opts.mode.relocatable(),
                opts.mode.lld(),
                opts.notes
                    .generated()
                    .with_properties(!property_inputs.is_empty())
                    .with_attributes(files, &riscv_attribute_inputs),
            ),
        )?,
        None => Vec::new(),
    };
    Ok(BinCore {
        outsecs,
        placement_candidates: vec![None; placements.len()],
        placements,
        script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        link_warnings,
        has_eh_frame,
        gnu_text_groups,
        prescanned: None,
    })
}
