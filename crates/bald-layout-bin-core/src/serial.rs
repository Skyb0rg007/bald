use crate::BinOptions;
use anyhow::{Context, Result, bail};
use bald_arithmetic::checked_align_up_pow2 as align_up;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXCLUDE, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHF_TLS, SHF_WRITE,
    SHT_GROUP, SHT_NOBITS, SHT_PROGBITS,
};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_classify::dropped_final_metadata;
use bald_layout_bin_names::{
    OrphanNaming, SectionDisposition, decompressed_debug_suffix, incremental_pad_eligible,
    incremental_slot, is_eh_frame_section, is_gnu_property_section, is_linker_ir_section,
    is_riscv_attributes_section, merge_class_name, name_irrelevant_type, named_by_default_script,
    output_name_from, scripted_orphan_name, section_disposition,
};
use bald_layout_bin_script::{Contrib, ContribRank, apply_script_order};
use bald_layout_bin_types::BinCore;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_script_types::OutSecs;
use bald_layout_types::LinkWarning;
use bald_merge_eligibility::is_mergeable;
pub(super) fn bin<'link, const COMMON: bool>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
) -> Result<BinCore<'link>> {
    let strip_debug = opts.debug;
    let execstack = opts.notes.execstack();
    let relocatable = opts.mode.relocatable();
    let script = opts.script;
    let orphan_classes =
        script.map(|sc| bald_layout_script_flags::orphans::Classes::new(sc, files, discarded));
    let naming = OrphanNaming::of(opts.keep_text_section_prefix, script, opts.mode.lld());
    let mut outsecs = OutSecs::default();
    let bindings = bald_layout_script_types::ScriptBindings::new(opts.script);
    let mut merge_inputs = Vec::new();
    let mut property_inputs = Vec::new();
    let mut riscv_attribute_inputs = Vec::new();
    let mut priority_inputs = Vec::new();
    let mut link_order_inputs = Vec::new();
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
    for (file_idx, obj) in files.iter().enumerate() {
        let file_placements = storage.with_arena(|arena| {
            arena.slice(
                obj.sections.len(),
                Placement {
                    out_sec: DROPPED,
                    offset: 0,
                },
            )
        });
        let comdat_mask = discarded[file_idx].as_deref();
        // Under -r, members of surviving section groups must remain whole
        // sections so the re-emitted SHT_GROUP can reference them; bin them
        // into their own (unmerged) output sections.
        let mut group_member = vec![false; obj.sections.len()];
        if relocatable {
            for (gsec, _) in obj
                .sections
                .iter()
                .enumerate()
                .filter(|(_, shdr)| shdr.sh_type == SHT_GROUP)
            {
                let content = obj.group_content(storage, gsec)?;
                let survives = !content
                    .members
                    .iter()
                    .any(|&m| comdat_mask.is_some_and(|msk| msk[m.index()]));
                if survives {
                    for &m in content.members {
                        group_member[m.index()] = true;
                    }
                }
            }
        }
        // Under -r a SHF_LINK_ORDER section bins after the one it describes:
        // each output section it names keeps its own, as in ld and lld.
        let deferred = |&i: &usize| relocatable && obj.sections[i].sh_flags & SHF_LINK_ORDER != 0;
        let count = obj.sections.len();
        for shndx in (0..count)
            .filter(|i| !deferred(i))
            .chain((0..count).filter(deferred))
        {
            let shdr = &obj.sections[shndx];
            let comdat_dropped = comdat_mask.is_some_and(|m| m[shndx]);
            // Every placement starts out DROPPED; only kept sections write one.
            if name_irrelevant_type(shdr.sh_type)
                || comdat_dropped
                || !relocatable && dropped_final_metadata(obj, shndx, opts.mode.lld())?
            {
                continue;
            }
            // Legacy -gz=zlib-gnu sections decompress at parse; their output
            // section carries the modern name (.zdebug_info → .debug_info),
            // since the contents are no longer in the ZLIB-header format.
            let raw_name = obj.section_name(shdr);
            let in_name = match decompressed_debug_suffix(obj, shndx, raw_name) {
                Some(suffix) => {
                    let renamed = [b".debug_", suffix].concat();
                    storage.retain(renamed).as_slice()
                }
                None => raw_name,
            };
            let disposition = section_disposition(shdr, in_name, strip_debug);
            if let SectionDisposition::LinkWarning(symbol) = disposition {
                link_warnings.push(LinkWarning {
                    symbol,
                    text: obj.section_bytes(shndx)?,
                });
            }
            if !matches!(disposition, SectionDisposition::Placed)
                && !(relocatable
                    && (is_linker_ir_section(in_name)
                        || shdr.sh_flags & SHF_EXCLUDE != 0
                        // A `-r` output is an input to a later link, and
                        // that link is the one meant to deliver the message.
                        || in_name.starts_with(b".gnu.warning.")))
            {
                continue;
            }
            // Query once; /DISCARD/ also outranks merged notes.
            let script_place =
                bald_layout_bin_classify::script_placement::<COMMON>(script, obj, shndx, in_name);
            if script_place == Some(bald_script_sections::Place::Discard) {
                continue;
            }
            // A section a script explicitly routed is placed where the
            // script put it, whole: the dedup machinery names output
            // sections for itself, deep inside a parallel scan that never
            // sees the script, and its fragments would land at the end of
            // the output section rather than between the specs that asked
            // for them — inside any symbols the script wrapped around them.
            // An INSERT script's unnamed sections still deduplicate (keeping
            // its `.rodata` small); a replacing script's keep their names.
            // The SHF_MERGE test comes first so the rest skip fetching
            // section bytes and relocations.
            if !relocatable
                && (script_place, naming.replacing_script) == (None, false)
                && shdr.sh_flags & SHF_MERGE != 0
                && is_mergeable(
                    shdr,
                    obj.section_bytes(shndx)?,
                    !obj.relas_for(shndx)?.is_empty(),
                )
            {
                merge_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                file_placements[shndx] = Placement {
                    out_sec: MERGE_SEC,
                    offset: 0,
                };
                continue;
            }
            // Program property notes are not concatenated: their properties
            // merge (AND for feature bits, OR for ISA sets) into one
            // synthetic note built below.
            if is_gnu_property_section(in_name) {
                property_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                continue;
            }
            if is_riscv_attributes_section(in_name, obj.e_machine) {
                riscv_attribute_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                continue;
            }
            if !relocatable && is_eh_frame_section(in_name) {
                file_placements[shndx] = Placement {
                    out_sec: EH_FRAME_SEC,
                    offset: 0,
                };
                has_eh_frame = true;
                continue;
            }
            // -r preserves names for a later link's section GC. With
            // --relocatable-merge-sections, use final-link names, retaining
            // merge-section names or the .rodata record-class name.
            let mut name = if !relocatable {
                scripted_orphan_name(obj.name, in_name, shdr, naming)
            } else if !opts.relocatable_merge_sections {
                in_name
            } else if shdr.sh_flags & SHF_MERGE != 0 {
                merge_class_name(
                    storage,
                    in_name,
                    shdr.sh_flags,
                    shdr.sh_entsize,
                    shdr.sh_addralign,
                )
            } else {
                output_name_from(obj.name, in_name)
            };
            // Claimed inputs follow the script; orphans and ld -r group members keep theirs.
            let mut rank = ContribRank::ORPHAN;
            if let Some(bald_script_sections::Place::Into {
                name: into,
                rank: r,
                ..
            }) = script_place.filter(|_| !group_member[shndx] || opts.mode.lld())
            {
                name = into;
                rank = ContribRank::named(r)?;
            }
            let init_name = output_name_from(obj.name, in_name);
            if init_name == b".init_array" || init_name == b".fini_array" {
                // The number in `.init_array.00101` is a later link's sort
                // key, so `-r` keeps each priority section distinct, as GNU
                // ld does. Only the final link collapses them, or a `-r`
                // asked to merge by name, whose merged array is sorted here.
                if (!relocatable || opts.relocatable_merge_sections) && script.is_none() {
                    priority_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                }
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
            }
            // Bare --unique keeps each orphan distinct. Check lazily because
            // without a script this walks the default script's name table.
            let orphan = || {
                if script.is_some() {
                    script_place.is_none()
                } else {
                    !named_by_default_script(in_name)
                }
            };
            // Explicit script outputs merge even group members, as in LLD.
            // Their placements must name the section whose body replays them.
            let idx = if (group_member[shndx] && rank.spec().is_none())
                || (opts.unique_orphans && orphan())
                || opts.unique.as_ref().is_some_and(|p| p.matches(in_name))
            {
                outsecs.add_unique(in_name, shdr.sh_flags, shdr.sh_type)
            } else if let Some(target) = (deferred(&shndx) && rank.spec().is_none())
                .then(|| {
                    file_placements
                        .get(shdr.sh_link as usize)?
                        .out_sec
                        .output_section()
                })
                .flatten()
            {
                *link_order_secs
                    .entry((name, target))
                    .or_insert_with(|| outsecs.add_another(name, shdr.sh_flags, shdr.sh_type))
            } else {
                match rank.spec().and_then(|spec| bindings.command(spec)) {
                    Some(command) => {
                        outsecs.get_script_sec(name, shdr.sh_flags, shdr.sh_type, command)
                    }
                    None => match &orphan_classes {
                        Some(classes) => classes.section(
                            &mut outsecs,
                            name,
                            shdr.sh_flags,
                            shdr.sh_type,
                            opts.mode.lld(),
                        ),
                        None => {
                            outsecs.get_sec_for(name, shdr.sh_flags, shdr.sh_type, opts.mode.lld())
                        }
                    },
                }
            };
            let osec = &mut outsecs.secs[idx];
            osec.inputs.add_ordinary();
            // Merge flags and promote NOBITS when a contributor has contents.
            osec.flags |= shdr.sh_flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS);
            if obj.e_machine == bald_elf_types::EM_X86_64 {
                osec.flags |= shdr.sh_flags & 0x1000_0000;
            }
            if relocatable || shdr.sh_flags & SHF_MERGE != 0 || osec.entsize != 0 {
                // Retain contributor flags and entsize for the final link,
                // excluding SHF_COMPRESSED because the contents are decompressed.
                // As in ld, SHF_MERGE and SHF_STRINGS stay only while every
                // input with contents agrees on them and on the entsize.
                let merge = SHF_MERGE | bald_elf_types::SHF_STRINGS;
                let differs = osec.flags & merge != shdr.sh_flags & merge
                    || (shdr.sh_flags & SHF_MERGE != 0 && osec.entsize != shdr.sh_entsize);
                if osec.size == 0 {
                    (osec.flags, osec.entsize) = (osec.flags & !merge, 0);
                }
                osec.flags |= shdr.sh_flags
                    & if relocatable {
                        !bald_elf_types::SHF_COMPRESSED
                    } else {
                        merge
                    };
                osec.entsize = osec.entsize.max(shdr.sh_entsize);
                if osec.size != 0 && differs {
                    (osec.flags, osec.entsize) = (osec.flags & !merge, 0);
                }
            }
            if osec.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                osec.sh_type = shdr.sh_type;
            }
            let (sec_size, align) = obj.section_geometry(shndx);
            // Bytes relaxation deleted (zero for non-relaxed sections).
            let sec_size =
                sec_size - deletions.total(InputSectionId::from_usize_unchecked(file_idx, shndx));
            if !align.is_power_of_two() {
                bail!(
                    "{}: section alignment {} is not a power of two",
                    obj.name,
                    align
                );
            }
            osec.align = osec.align.max(align);
            osec.size =
                align_up(osec.size, align).context("output section alignment overflows u64")?;
            file_placements[shndx] = Placement {
                out_sec: idx.into(),
                offset: osec.size,
            };
            // Its output section's name (under `--unique`, not `name`).
            let advance = if opts.incremental
                && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, &osec.name)
            {
                incremental_slot(sec_size)
            } else {
                sec_size
            };
            osec.size = osec
                .size
                .checked_add(advance)
                .context("output section size overflows u64")?;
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
    // Replay script bodies over contributions packed in input order.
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
        prescanned: None,
        merge_gc: None,
    })
}
