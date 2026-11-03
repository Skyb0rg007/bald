//! Frontend contracts for input-section metadata and output merging.
#![forbid(clippy::pub_use)]
use anyhow::{Result, bail};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_NOBITS, SHT_NOTE, SHT_PROGBITS, SHT_X86_64_UNWIND};
use bald_input_types::{FileRef, ObjectFile};
use bald_script_sections::{Place, Sections};
use rustc_hash::FxHashMap;

/// Build IDs describe the output that generated them. Only GNU partial
/// links retain input IDs, even when a script explicitly claims the section.
#[inline(always)]
pub fn discard_build_id(object: &ObjectFile<'_>, index: usize, gnu_partial: bool) -> bool {
    !gnu_partial
        && object.sections[index].sh_type == SHT_NOTE
        && object.section_name(&object.sections[index]) == b".note.gnu.build-id"
}

/// LLD refuses incompatible TLS flags/types instead of silently merging them.
/// GNU's permissive merging remains independent of this validation.
pub fn validate_lld(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    script: Option<&Sections>,
    relocatable: bool,
    keep_text_prefix: bool,
    merge_sections: bool,
) -> Result<()> {
    // Plain PROGBITS/NOBITS contributors are mutually compatible. Keep
    // ordinary links out of the indexed validation path entirely.
    if !files.iter().any(|file| {
        file.sections.iter().any(|section| {
            section.sh_flags & (SHF_TLS | bald_elf_types::SHF_MERGE | bald_elf_types::SHF_LINK_ORDER) != 0
                || section.sh_type >= 0x6000_0000 && !bald_layout_bin_names::name_irrelevant_type(section.sh_type)
        })
    }) {
        return Ok(());
    }
    if compatible(files, discarded, script, relocatable, keep_text_prefix, merge_sections) {
        return Ok(());
    }
    let mut seen = FxHashMap::default();
    for (fi, file) in files.iter().enumerate() {
        for (si, section) in file.sections.iter().enumerate() {
            if section.sh_type >= 0x8000_0000 && section.sh_flags & SHF_ALLOC != 0 {
                bail!("{}: unknown section type {:#x}", file.name, { section.sh_type });
            }
            if discarded[fi].as_ref().is_some_and(|mask| mask[si])
                || bald_layout_bin_names::name_irrelevant_type(section.sh_type)
            {
                continue;
            }
            let name = file.section_name(section);
            if merge_sections
                && section.sh_size != 0
                && section.sh_entsize != 0
                && section.sh_flags & (bald_elf_types::SHF_MERGE | bald_elf_types::SHF_WRITE)
                    == bald_elf_types::SHF_MERGE | bald_elf_types::SHF_WRITE
            {
                bail!(
                    "{}: ({}): writable SHF_MERGE section is not supported",
                    file.name,
                    String::from_utf8_lossy(name)
                );
            }
            if !relocatable
                && section.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                && let Some(target) = file.sections.get(section.sh_link as usize)
                && (merge_sections
                    && target.sh_size != 0
                    && target.sh_entsize != 0
                    && target.sh_flags & bald_elf_types::SHF_MERGE != 0
                    || bald_layout_bin_names::is_eh_frame_section(file.section_name(target)))
            {
                bail!(
                    "a section {} with SHF_LINK_ORDER should not refer a non-regular section: {}:({})",
                    String::from_utf8_lossy(name),
                    file.name,
                    String::from_utf8_lossy(file.section_name(target))
                );
            }
            let place = script.and_then(|script| script.place(file.origin.source(file.name), name, section.sh_flags));
            let name = match place {
                Some(Place::Discard) => continue,
                Some(Place::Into { name, .. }) => name,
                None if !relocatable => {
                    bald_layout_bin_names::orphan_output_name(file.name, name, keep_text_prefix, true)
                }
                None => name,
            };
            if let Some(&(flags, kind)) = seen.get(name) {
                if (flags ^ section.sh_flags) & SHF_TLS != 0 {
                    bail!("{}: incompatible section flags for {}", file.name, String::from_utf8_lossy(name));
                }
                if kind != section.sh_type && !(can_merge(kind) && can_merge(section.sh_type)) {
                    bail!("{}: section type mismatch for {}", file.name, String::from_utf8_lossy(name));
                }
            } else {
                seen.insert(name, (section.sh_flags, section.sh_type));
            }
        }
    }
    Ok(())
}

/// The distinct (TLS flag, type) pairs one file feeds into each output name,
/// its first contributor's pair first.
type OutputKinds<'a> = FxHashMap<&'a [u8], Vec<(u64, u32)>>;

/// Whether `validate_lld` finds nothing to reject, decided in parallel: each
/// file summarizes the TLS flag and type of every output name it feeds, and
/// each name's first contributor is checked against all of them. The serial
/// walk runs only when something fails, to report the same first error.
fn compatible(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    script: Option<&Sections>,
    relocatable: bool,
    keep_text_prefix: bool,
    merge_sections: bool,
) -> bool {
    use rayon::prelude::*;
    let summaries: Option<Vec<OutputKinds<'_>>> = (files.par_iter().enumerate())
        .map(|(fi, file)| {
            let mut names: OutputKinds<'_> = FxHashMap::default();
            for (si, section) in file.sections.iter().enumerate() {
                if section.sh_type >= 0x8000_0000 && section.sh_flags & SHF_ALLOC != 0 {
                    return None;
                }
                if discarded[fi].as_ref().is_some_and(|mask| mask[si])
                    || bald_layout_bin_names::name_irrelevant_type(section.sh_type)
                {
                    continue;
                }
                let name = file.section_name(section);
                let writable_merge = bald_elf_types::SHF_MERGE | bald_elf_types::SHF_WRITE;
                if merge_sections
                    && section.sh_size != 0
                    && section.sh_entsize != 0
                    && section.sh_flags & writable_merge == writable_merge
                {
                    return None;
                }
                if !relocatable
                    && section.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                    && let Some(target) = file.sections.get(section.sh_link as usize)
                    && (merge_sections
                        && target.sh_size != 0
                        && target.sh_entsize != 0
                        && target.sh_flags & bald_elf_types::SHF_MERGE != 0
                        || bald_layout_bin_names::is_eh_frame_section(file.section_name(target)))
                {
                    return None;
                }
                let place =
                    script.and_then(|script| script.place(file.origin.source(file.name), name, section.sh_flags));
                let name = match place {
                    Some(Place::Discard) => continue,
                    Some(Place::Into { name, .. }) => name,
                    None if !relocatable => {
                        bald_layout_bin_names::orphan_output_name(file.name, name, keep_text_prefix, true)
                    }
                    None => name,
                };
                let kind = (section.sh_flags & SHF_TLS, section.sh_type);
                let kinds = names.entry(name).or_default();
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
            Some(names)
        })
        .collect();
    let Some(summaries) = summaries else {
        return false;
    };
    let mut first: FxHashMap<&[u8], (u64, u32)> = FxHashMap::default();
    for names in &summaries {
        for (&name, kinds) in names {
            let (tls, kind) = *first.entry(name).or_insert(kinds[0]);
            if kinds
                .iter()
                .any(|&(other_tls, other)| other_tls != tls || other != kind && !(can_merge(kind) && can_merge(other)))
            {
                return false;
            }
        }
    }
    true
}

/// A zero-length ARM code section contributes no EHABI coverage.
#[inline(always)]
pub fn empty_arm_exidx(obj: &ObjectFile<'_>, index: usize) -> bool {
    let section = &obj.sections[index];
    section.sh_type == 0x7000_0001
        && obj.e_machine == bald_elf_types::EM_ARM
        && obj.sections.get(section.sh_link as usize).is_some_and(|code| code.sh_size == 0)
}

/// An LLD image base bounds every allocated section in the built-in layout.
pub fn validate_image_base(
    sections: &[bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    base: u64,
) -> Result<()> {
    for section in order.iter().map(|id| &sections[*id]) {
        if section.flags & SHF_ALLOC != 0 && section.size != 0 && section.addr < base {
            bail!(
                "section '{}' address ({:#x}) is smaller than image base ({base:#x}); specify --image-base",
                String::from_utf8_lossy(&section.name),
                section.addr
            );
        }
    }
    Ok(())
}

fn can_merge(kind: u32) -> bool {
    matches!(
        kind,
        SHT_PROGBITS
            | SHT_NOBITS
            | SHT_NOTE
            | SHT_X86_64_UNWIND
            | bald_elf_types::SHT_INIT_ARRAY
            | bald_elf_types::SHT_FINI_ARRAY
            | bald_elf_types::SHT_PREINIT_ARRAY
    )
}
