//! Input-section edits mold offers on the command line: `--zero-to-bss`
//! turns all-zero data into BSS, and `--discard-section` leaves sections of
//! a given name out. Script COMMON discards run after resolution and GC.
//! Each pass returns early unless its option or script rule applies.

use anyhow::Result;
use rayon::prelude::*;
mod excluded;
pub mod stabs;

use bald_elf_abi::Shdr;
use bald_elf_types::{
    SHF_ALLOC, SHF_COMPRESSED, SHF_EXCLUDE, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHF_TLS,
    SHF_WRITE, SHT_NOBITS, SHT_PROGBITS,
};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, ObjectFile};
use bald_layout_bin_names::{is_eh_frame_section, name_irrelevant_type, output_name};
use bald_resolve_types::{Definition, Resolution};
use bald_script_sections::{Place, Sections};

/// Discard allocated COMMON after GC has selected the live references. The
/// winning definition still participates in resolution: a strong definition
/// that superseded a tentative one must survive, as must tentative `-r` output.
pub fn discard_common(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    script: Option<&Sections>,
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    resolution: &mut Resolution<'_>,
) -> Result<()> {
    let Some(script) = script.filter(|_| resolution.has_common) else {
        return Ok(());
    };
    let selected = bald_layout_common_storage::selected(script);
    let mut all = matches!(script.common_place(), Some(Place::Discard));
    if !selected && !all {
        return Ok(());
    }
    if selected && !script.commands().iter().any(|command| matches!(command, bald_script_sections::Command::Discard(specs) if specs.iter().any(|spec| spec.common))) {
        return Ok(());
    }
    let mut need_owners = selected;
    if selected {
        let mut inputs = files
            .iter()
            .filter(|file| file.symbols.iter().any(|symbol| symbol.is_common()));
        if let Some(first) = inputs.next()
            && inputs.next().is_none()
        {
            if !matches!(
                script.common_place_for(Some(first.origin.source(first.name))),
                Some(Place::Discard)
            ) {
                return Ok(());
            }
            all = true;
            need_owners = false;
        }
    }
    let owners = need_owners.then(|| bald_layout_common_storage::owners(files, resolution));
    let mut changed = false;
    if let Some(owners) = owners {
        for (id, owner) in owners {
            if matches!(
                script.common_place_for(Some(
                    files[owner.file.index()]
                        .origin
                        .source(files[owner.file.index()].name)
                )),
                Some(Place::Discard)
            ) && let Definition::Common { size, .. } = resolution.globals[id.index()].def
            {
                resolution.globals[id.index()].def = Definition::DiscardedCommon { size };
                changed = true;
            }
        }
    } else if all {
        for global in &mut resolution.globals {
            if let Definition::Common { size, .. } = global.def {
                global.def = Definition::DiscardedCommon { size };
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(());
    }
    files.par_iter().enumerate().try_for_each(|(fi, file)| -> Result<()> {
        for (si, section) in file.sections.iter().enumerate() {
            if section.sh_flags & SHF_ALLOC == 0 || discarded[fi].as_ref().is_some_and(|mask| mask[si]) {
                continue;
            }
            if bald_layout_script_flags::input_relocations_discarded(
                script, file.origin.source(file.name), file.section_name(section), section.sh_flags) {
                continue;
            }
            for relocation in file.relas_for(si)? {
                let Some(local) = (relocation.sym() as usize).checked_sub(file.first_global) else { continue };
                let Some(&id) = resolution.file_globals[fi].get(local) else { continue };
                let global = &resolution.globals[id.index()];
                if matches!(global.def, Definition::DiscardedCommon { .. }) {
                    return Err(bald_error::invalid_invocation(format!(
                        "{}: `{}` referenced in section `{}`: defined in discarded section `COMMON'",
                        file.name, diagnostics.symbol(global.name), String::from_utf8_lossy(file.section_name(section)),
                    )));
                }
            }
        }
        Ok(())
    })
}

/// A live allocated section's relocation against a global whose defining
/// section a script's `/DISCARD/` removed, or that a final link drops
/// silently (any `SHF_EXCLUDE` section, a non-empty `.note.GNU-stack`, GCC
/// LTO IR, and under GNU ld `.gnu.warning.*`), would otherwise resolve
/// to zero. This is diagnosed rather than silently binding to zero. GNU ld
/// refuses executable references, but accepts some shared links with a zero
/// relative relocation; Bald deliberately retains the stricter diagnostic.
/// `.eh_frame` and `.gcc_except_table` are exempt as in GNU ld. LLD partial
/// links defer these references; GNU partial links still enforce /DISCARD/,
/// while preserving ordinary SHF_EXCLUDE sections. Without a `/DISCARD/` or any
/// such input this returns at once, and the relocations
/// are read only when a winning definition really sits in a discarded
/// section. Under
/// `--noinhibit-exec` (`report_only`) each is reported and the link goes on
/// to write its output, as GNU ld's does.
pub fn check_script_discarded_references(
    (diagnostics, lld, relocatable): (&bald_args_diagnostics::Diagnostics, bool, bool),
    report_only: bool,
    shared_imports: bool,
    script: Option<Option<&Sections>>,
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    resolution: &mut Resolution<'_>,
) -> Result<()> {
    let Some(script) = script else {
        return Ok(());
    };
    let script = script.filter(|script| {
        script
            .commands()
            .iter()
            .any(|command| matches!(command, bald_script_sections::Command::Discard(_)))
    });
    let excluded = |file: &FileRef<'_>, shdr: &Shdr| {
        !relocatable
            && bald_section_class::features::excluded(
                shdr,
                file.shstrtab
                    .get(shdr.sh_name as usize..)
                    .unwrap_or_default(),
                lld,
            )
    };
    if script.is_none()
        && (relocatable
            || !files
                .iter()
                .any(|file| file.section_features.has_excluded(lld)))
    {
        return Ok(());
    }
    let dropped = |fi: usize, si: usize| discarded[fi].as_ref().is_some_and(|mask| mask[si]);
    let section_gone = |fi: usize, file: &FileRef<'_>, si: usize, shdr: &Shdr| {
        !name_irrelevant_type(shdr.sh_type)
            && (excluded(file, shdr)
                || !dropped(fi, si)
                    && script.is_some_and(|script| {
                        script.place(
                            file.origin.source(file.name),
                            file.section_name(shdr),
                            shdr.sh_flags,
                        ) == Some(Place::Discard)
                    }))
    };
    // Without script patterns, inspect winning definitions before allocating
    // masks for every section. Only these can need a report or import rewrite.
    let excluded = if relocatable {
        excluded::Definitions::default()
    } else {
        excluded::unresolved_definitions(files, resolution, lld)
    };
    let definitions_checked = script.is_none();
    let dropped_locals = !lld
        && !relocatable
        && files.iter().enumerate().any(|(fi, file)| {
            file.section_features.has_excluded(lld)
                && (0..file.first_global).any(|si| {
                    file.sym_real_section(si).is_some_and(|section| {
                        section_gone(fi, file, section.index(), &file.sections[section.index()])
                    })
                })
        });
    if definitions_checked
        && !dropped_locals
        && excluded.is_empty()
        && !resolution.globals.par_iter().any(|global| {
            let Definition::Section(id) = global.def else {
                return false;
            };
            let file = &files[id.file.index()];
            if file.common_storage.is_some() || !file.section_features.has_excluded(lld) {
                return false;
            }
            file.sym_real_section(id.sym.index())
                .is_some_and(|section| {
                    file.sections.get(section.index()).is_some_and(|shdr| {
                        section_gone(id.file.index(), file, section.index(), shdr)
                    })
                })
        })
    {
        return Ok(());
    }
    let gone: Vec<Vec<bool>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, file)| {
            if file.common_storage.is_some() {
                return Vec::new();
            }
            let sections = file.sections.iter().enumerate();
            sections
                .map(|(si, shdr)| section_gone(fi, file, si, shdr))
                .collect()
        })
        .collect();
    excluded::restore_referenced(files, discarded, &gone, script, resolution, excluded)?;
    if shared_imports && lld {
        // LLD shared links demote visible excluded definitions to imports.
        // Preserve a real dynamic identity, not a silently zero-valued address.
        resolution.globals.par_iter_mut().for_each(|global| {
            if global.visibility != 0 {
                return;
            }
            let Definition::Section(id) = global.def else {
                return;
            };
            let object = &files[id.file.index()];
            let symbol = &object.symbols[id.sym.index()];
            if object
                .sym_real_section(id.sym.index())
                .is_some_and(|section| {
                    gone[id.file.index()].get(section.index()) == Some(&true)
                        && object.sections[section.index()].sh_flags & SHF_EXCLUDE != 0
                        && !script.is_some_and(|sc| {
                            sc.place(
                                object.origin.source(object.name),
                                object.section_name(&object.sections[section.index()]),
                                object.sections[section.index()].sh_flags,
                            ) == Some(Place::Discard)
                        })
                })
            {
                global.def = Definition::Dynamic {
                    source: bald_resolve_types::DynamicSource::UNRESOLVED,
                    sym_type: symbol.sym_type(),
                    size: 0,
                    weak: symbol.binding() == bald_elf_types::STB_WEAK,
                };
            }
        });
    }
    let defined_in_gone = |global: &bald_resolve_types::Global| match global.def {
        Definition::Section(r) => files[r.file.index()]
            .sym_real_section(r.sym.index())
            .is_some_and(|section| gone[r.file.index()].get(section.index()) == Some(&true)),
        Definition::Common { .. }
        | Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => false,
    };
    let local_partial = relocatable && !lld && script.is_some();
    if !local_partial
        && (!definitions_checked || (shared_imports && lld))
        && !resolution.globals.par_iter().any(defined_in_gone)
    {
        return Ok(());
    }
    let reports = files.par_iter().enumerate().map(|(fi, file)| -> Result<Vec<String>> {
        let mut reports = Vec::new();
        for (si, section) in file.sections.iter().enumerate() {
            let name = file.section_name(section);
            if section.sh_flags & SHF_ALLOC == 0
                || dropped(fi, si)
                || gone[fi].get(si) == Some(&true)
                || is_eh_frame_section(name)
                || name == b".gcc_except_table"
                || (section.sh_flags & SHF_LINK_ORDER != 0
                    && gone[fi].get(section.sh_link as usize) == Some(&true))
                || script.is_some_and(|script| {
                    bald_layout_script_flags::input_relocations_discarded(
                        script,
                        file.origin.source(file.name),
                        name,
                        section.sh_flags,
                    )
                })
            {
                continue;
            }
            for relocation in file.relas_for(si)? {
                let symbol = relocation.sym() as usize;
                let Some(local) = symbol.checked_sub(file.first_global) else {
                    if (local_partial || dropped_locals) && let Some(target) = file.sym_real_section(symbol)
                        && gone[fi].get(target.index()) == Some(&true)
                    {
                        let text = format!(
                            "`{}' referenced in section `{}' of {}: defined in discarded section `{}'",
                            diagnostics.symbol(file.sym_name(&file.symbols[symbol])),
                            String::from_utf8_lossy(name), file.name,
                            String::from_utf8_lossy(file.section_name(&file.sections[target.index()])),
                        );
                        if !report_only {
                            return Err(bald_error::invalid_invocation(text));
                        }
                        reports.push(text);
                    }
                    continue;
                };
                let Some(&id) = resolution.file_globals[fi].get(local) else {
                    continue;
                };
                let global = &resolution.globals[id.index()];
                if let Definition::Section(r) = global.def
                    && defined_in_gone(global)
                {
                    let owner = &files[r.file.index()];
                    let target = owner.sym_real_section(r.sym.index()).unwrap();
                    let text = format!(
                        "`{}' referenced in section `{}' of {}: defined in discarded section `{}' of {}",
                        diagnostics.symbol(global.name),
                        String::from_utf8_lossy(name),
                        file.name,
                        String::from_utf8_lossy(
                            owner.section_name(&owner.sections[target.index()])
                        ),
                        owner.name,
                    );
                    if !report_only {
                        return Err(bald_error::invalid_invocation(text));
                    }
                    reports.push(text);
                }
            }
        }
        Ok(reports)
    });
    for text in reports.collect::<Result<Vec<_>>>()?.into_iter().flatten() {
        if lld {
            diagnostics.warn(format_args!("{text}"));
            continue;
        }
        eprintln!("bald: error: {text} (--noinhibit-exec: writing the output anyway)");
    }
    Ok(())
}

/// `--zero-to-bss`: give every writable data section that holds nothing but
/// zero bytes and is not relocated the type `SHT_NOBITS`, so the output keeps
/// its address range without storing it. A compiler puts zero-initialized
/// data in `.bss` by itself, except for a section it was told to name
/// (`__attribute__((section(".x")))`) or under `-fno-zero-initialized-in-bss`.
///
/// Objects are frozen once parsed, so an object with such a section is
/// replaced by a copy whose section headers say NOBITS; the rest of the link
/// then treats those sections as it treats any other BSS. Beyond mold's
/// conditions this leaves alone what would break as BSS: TLS data (the TLS
/// template's NOBITS tail is `.tbss`'s alone), `.data.rel.ro` (it must stay
/// inside the RELRO run), and mergeable or compressed sections, whose bytes
/// have other readers.
pub fn zero_to_bss<'link>(storage: &'link LinkStorage, files: &mut [FileRef<'link>]) -> Result<()> {
    // Keep mixed identifier arrays contiguous for their start/stop bounds.
    // Fully zero arrays can still become NOBITS; naturally incompatible input
    // types retain their distinct orphan identities.
    let mut mixed_identifiers = std::collections::BTreeSet::new();
    for object in files.iter() {
        for (index, section) in object.sections.iter().enumerate() {
            if section.sh_type != SHT_PROGBITS {
                continue;
            }
            let name = object.section_name(section);
            if name
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                && !converts(object, index, section)?
            {
                mixed_identifiers.insert(name);
            }
        }
    }
    let edited = files
        .par_iter()
        .map(|obj| {
            let mut zero = Vec::new();
            for (index, shdr) in obj.sections.iter().enumerate() {
                if converts(obj, index, shdr)?
                    && !mixed_identifiers.contains(obj.section_name(shdr))
                {
                    zero.push(index);
                }
            }
            if zero.is_empty() {
                return Ok(None);
            }
            let mut sections = obj.sections.to_vec();
            for index in zero {
                sections[index].sh_type = SHT_NOBITS;
            }
            let sections: &'link [Shdr] = storage.retain(sections).as_slice();
            // SAFETY: metadata teardown drops owned containers without reading borrowed input.
            let edited: FileRef<'link> =
                unsafe { storage.retain_borrowed(ObjectFile { sections, ..**obj }) };
            Ok(Some(edited))
        })
        .collect::<Vec<Result<_>>>();
    for (file, edited) in files.iter_mut().zip(edited) {
        if let Some(edited) = edited? {
            *file = edited;
        }
    }
    Ok(())
}

fn converts(obj: &ObjectFile<'_>, index: usize, shdr: &Shdr) -> Result<bool> {
    const REQUIRED: u64 = SHF_ALLOC | SHF_WRITE;
    const EXCLUDED: u64 = SHF_EXECINSTR | SHF_TLS | SHF_MERGE | SHF_COMPRESSED;
    if shdr.sh_type != SHT_PROGBITS
        || shdr.sh_flags & (REQUIRED | EXCLUDED) != REQUIRED
        || shdr.sh_size == 0
        || !obj.relas_for(index)?.is_empty()
        || output_name(obj.section_name(shdr)) == b".data.rel.ro"
    {
        return Ok(false);
    }
    // OR-folding a chunk vectorizes where a byte-at-a-time early exit
    // would not; data sections are small enough that finishing a chunk
    // past the first nonzero byte costs nothing.
    Ok(obj
        .section_bytes(index)?
        .chunks(256)
        .all(|chunk| chunk.iter().fold(0, |acc, &byte| acc | byte) == 0))
}

/// `--discard-section=NAME`: input sections of exactly these names join the
/// COMDAT discard masks, so they are dropped the way a losing group member
/// is, and a symbol defined in one is not a definition — a reference to it
/// is undefined, as with mold. A kept allocated section that reaches into a
/// discarded one through a local symbol would otherwise point at address
/// zero, so that is an error, worded as GNU ld words it.
pub fn discard_sections(
    files: &[FileRef<'_>],
    names: &[String],
    script: Option<&Sections>,
    discarded: &mut [Option<Vec<bool>>],
) -> Result<()> {
    files
        .par_iter()
        .zip(discarded.par_iter_mut())
        .try_for_each(|(obj, mask)| {
            for (index, shdr) in obj.sections.iter().enumerate() {
                if name_irrelevant_type(shdr.sh_type) {
                    continue;
                }
                let name = obj.section_name(shdr);
                if names.iter().any(|wanted| wanted.as_bytes() == name) {
                    mask.get_or_insert_with(|| vec![false; obj.sections.len()])[index] = true;
                }
            }
            match mask {
                Some(mask) => check_local_references(obj, mask, script),
                None => Ok(()),
            }
        })
}

fn check_local_references(
    obj: &ObjectFile<'_>,
    mask: &[bool],
    script: Option<&Sections>,
) -> Result<()> {
    for (index, shdr) in obj.sections.iter().enumerate() {
        if mask[index] || shdr.sh_flags & SHF_ALLOC == 0 || name_irrelevant_type(shdr.sh_type) {
            continue;
        }
        if script.is_some_and(|script| {
            bald_layout_script_flags::input_relocations_discarded(
                script,
                obj.origin.source(obj.name),
                obj.section_name(shdr),
                shdr.sh_flags,
            )
        }) {
            continue;
        }
        // `.eh_frame` drops the FDE of a discarded function, and a
        // SHF_LINK_ORDER section goes with the section it is linked to.
        if is_eh_frame_section(obj.section_name(shdr))
            || (shdr.sh_flags & SHF_LINK_ORDER != 0
                && mask.get(shdr.sh_link as usize).is_some_and(|&gone| gone))
        {
            continue;
        }
        for rela in obj.relas_for(index)? {
            let symbol = rela.sym() as usize;
            if symbol == 0 || symbol >= obj.first_global {
                continue;
            }
            let Some(target) = obj.sym_real_section(symbol) else {
                continue;
            };
            if mask.get(target.index()).is_some_and(|&gone| gone) {
                let target = &obj.sections[target.index()];
                let sym = &obj.symbols[symbol];
                let name = match obj.sym_name(sym) {
                    b"" => obj.section_name(target),
                    name => name,
                };
                return Err(bald_error::invalid_invocation(format!(
                    "`{}' referenced in section `{}' of {}: defined in discarded section `{}'",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(obj.section_name(shdr)),
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(target)),
                )));
            }
        }
    }
    Ok(())
}

/// Resolution excludes final-link definitions before checking for duplicates.
/// Keep ordinary object links allocation-free using the parser's cached screen.
pub fn symbol_discard_masks(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    lld: bool,
) -> Option<Vec<Option<Vec<bool>>>> {
    let mut result = None;
    for (fi, file) in files.iter().enumerate() {
        if !file.section_features.has_excluded(lld) {
            continue;
        }
        for (si, section) in file.sections.iter().enumerate() {
            if section.sh_flags & SHF_EXCLUDE == 0 {
                continue;
            }
            let masks = result.get_or_insert_with(|| discarded.to_vec());
            masks[fi].get_or_insert_with(|| vec![false; file.sections.len()])[si] = true;
        }
    }
    result
}
