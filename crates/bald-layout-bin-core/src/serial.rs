//! Serial binning for small, relocatable, --unique, and
//! -z keep-text-section-prefix links.

use anyhow::{Result, bail};

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{
    GRP_COMDAT, SHF_EXCLUDE, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHF_STRINGS, SHF_WRITE,
    SHT_GROUP, SHT_NOBITS, SHT_PROGBITS,
};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_merge_scan::is_mergeable;
use bald_layout_bin_names::{
    SectionDisposition, decompressed_debug_suffix, incremental_pad_eligible, incremental_slot,
    is_eh_frame_section, is_gnu_property_section, is_linker_ir_section,
    is_riscv_attributes_section, kept_text_prefix, name_irrelevant_type, named_by_default_script,
    output_name_from, section_disposition,
};
use bald_layout_bin_script::{Contrib, ContribRank, apply_script_order};
use bald_layout_bin_types::BinCore;
use bald_layout_placement::DROPPED;
use bald_layout_placement::Deletions;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_script_types::OutSecs;
use bald_layout_types::LinkWarning;

use crate::BinOptions;

pub(super) fn bin<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
) -> Result<BinCore<'link>> {
    let strip_debug = opts.debug;
    let execstack = opts.execstack;
    let relocatable = opts.relocatable;
    let script = opts.script;
    let mut outsecs = OutSecs::default();
    let mut merge_inputs = Vec::new();
    let mut property_inputs = Vec::new();
    let mut riscv_attribute_inputs = Vec::new();
    let mut priority_inputs = Vec::new();
    let mut link_order_inputs = Vec::new();
    let mut link_warnings = Vec::new();
    // --- The original serial walk: -r, --unique, and small links.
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
        // Under -r, members of surviving COMDAT groups must remain whole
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
                if content.flags & GRP_COMDAT == 0 {
                    continue;
                }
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
        for (shndx, shdr) in obj.sections.iter().enumerate() {
            let comdat_dropped = comdat_mask.is_some_and(|m| m[shndx]);
            if name_irrelevant_type(shdr.sh_type) || comdat_dropped {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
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
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // Where the script sends this section, asked once: the answer
            // is a walk over its input specs, and the walk below needs it
            // too. `/DISCARD/` outranks every special case in between — a
            // script that discards `.note.*` means the merged property note
            // as well.
            let script_place = script.and_then(|sc| sc.place(obj.name, in_name, shdr.sh_flags));
            if script_place == Some(bald_script_sections::Place::Discard) {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // A section a script explicitly routed is placed where the
            // script put it, whole: the dedup machinery names output
            // sections for itself, deep inside a parallel scan that never
            // sees the script, and its fragments would land at the end of
            // the output section rather than between the specs that asked
            // for them — inside any symbols the script wrapped around them.
            // Everything the script did NOT name still deduplicates, which
            // is what keeps an `INSERT` script's ordinary `.rodata` from
            // growing by every duplicated string in the link.
            //
            // Gate on the SHF_MERGE flag before fetching the section bytes and
            // relocations: is_mergeable needs them, but only ~1% of sections
            // are mergeable, and `&&` short-circuits, so the other 99% skip the
            // section_bytes hashmap lookup and the relas_for slice build.
            if !relocatable
                && !matches!(script_place, Some(bald_script_sections::Place::Into { .. }))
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
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            if is_riscv_attributes_section(in_name, obj.e_machine) {
                riscv_attribute_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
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
            // A relocatable output is an input to a later link, and every
            // input section name it collapses is granularity that link can
            // never get back. GNU ld merges only exactly-equal names in -r,
            // so `.text.dead_alpha` stays its own section and a later
            // --gc-sections can still drop it; collapsing it into `.text`
            // fused the live and dead functions into one indivisible blob and
            // the final link kept all of them. `--relocatable-merge-sections`
            // asks for the final link's names anyway, as mold does: a
            // mergeable section keeps its own, or on `.rodata.*` the name of
            // its record class, which is what the final link merges by.
            let mut name = if !relocatable {
                match opts
                    .keep_text_section_prefix
                    .then(|| kept_text_prefix(in_name))
                    .flatten()
                {
                    Some(kept) => kept,
                    None => output_name_from(obj.name, in_name),
                }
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
            // A SECTIONS command decides where this section goes; only the
            // sections it never names fall back to the rule above.
            let mut rank = ContribRank::ORPHAN;
            if let Some(bald_script_sections::Place::Into {
                name: into,
                rank: r,
                ..
            }) = script_place
            {
                name = into;
                rank = ContribRank::named(r)?;
            }
            let init_name = output_name_from(obj.name, in_name);
            if init_name == b".init_array" || init_name == b".fini_array" {
                // A relocatable output is an input to a later link, and the
                // number in `.init_array.00101` is that link's sort key.
                // Collapsing the suffix here spends it: the entries keep
                // their order among themselves and lose it against every
                // other object, so a two-stage build initializes in the
                // wrong order, still links, and still runs. GNU ld keeps
                // each priority section distinct in `-r` output for exactly
                // this reason. Only the final link may collapse them — or a
                // `-r` asked to merge by name, whose merged array must then
                // be sorted here.
                if (!relocatable || opts.relocatable_merge_sections) && script.is_none() {
                    priority_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
                }
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_inputs.push(InputSectionId::from_usize_unchecked(file_idx, shndx));
            }
            // Bare `--unique`: an orphan input section gets an output
            // section to itself. Under a SECTIONS command an orphan is what
            // the script did not name; without one it is what ld's built-in
            // script does not name, which is the same question asked of a
            // script nobody wrote down.
            // Lazily, because answering it means walking the default
            // script's name table and nothing else on the link needs the
            // answer: the flag is off in every ordinary one.
            let orphan = || {
                if script.is_some() {
                    script_place.is_none()
                } else {
                    !named_by_default_script(in_name)
                }
            };
            let idx = if group_member[shndx]
                || (opts.unique_orphans && orphan())
                || opts.unique.as_ref().is_some_and(|p| p.matches(in_name))
            {
                outsecs.add_unique(in_name, shdr.sh_flags, shdr.sh_type)
            } else {
                outsecs.get_sec(name, shdr.sh_flags, shdr.sh_type)
            };
            let osec = &mut outsecs.secs[idx.index()];
            // Merge flags; a NOBITS output section becomes PROGBITS if any
            // contributor has file contents.
            osec.flags |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
            if relocatable {
                // Everything else a contributor declared travels too. Dropping
                // SHF_MERGE|SHF_STRINGS and the entsize left `.rodata.str1.8`
                // looking like plain data, so the final link could no longer
                // merge the strings a staged bundle had duplicated — 90 bytes
                // of `.rodata` where GNU ld's partial yielded 53, and no way
                // to recover it downstream.
                osec.flags |= shdr.sh_flags;
                osec.entsize = osec.entsize.max(shdr.sh_entsize);
            }
            if osec.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                osec.sh_type = shdr.sh_type;
            }
            let (sec_size, align) = obj.section_geometry(shndx);
            // riscv relaxation removes bytes from this section; its output is
            // that much shorter (zero for every non-relaxed section).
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
            osec.size = align_up(osec.size, align);
            file_placements[shndx] = Placement {
                out_sec: idx.into(),
                offset: osec.size,
            };
            let advance = if opts.incremental
                && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, name)
            {
                incremental_slot(sec_size)
            } else {
                sec_size
            };
            osec.size += advance;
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
    // The walk laid every output section out in input order. Where a script
    // named the section, its input specs decide the order instead: replay
    // the section's body over the contributions it collected.
    let script_plans = match script {
        Some(sc) => apply_script_order(
            sc,
            &mut outsecs,
            &contribs,
            opts.page_size,
            files,
            &link_order_inputs,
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
    })
}

/// mold's name for a mergeable `.rodata.*` input under
/// `--relocatable-merge-sections`: `.rodata.str<entsize>.<align>` for
/// strings and `.rodata.cst<entsize>` for constants, so a compiler's
/// per-symbol `.rodata.str1.1.<name>` joins its class and nothing else.
fn merge_class_name<'link>(
    storage: &'link LinkStorage,
    name: &'link [u8],
    flags: u64,
    entsize: u64,
    align: u64,
) -> &'link [u8] {
    if !name.starts_with(b".rodata.") {
        return name;
    }
    let align = align.max(1);
    let class = if flags & SHF_STRINGS != 0 {
        format!(".rodata.str{}.{align}", entsize.max(1))
    } else {
        format!(".rodata.cst{}", if entsize == 0 { align } else { entsize })
    };
    if class.as_bytes() == name {
        name
    } else {
        storage.retain(class.into_bytes()).as_slice()
    }
}
