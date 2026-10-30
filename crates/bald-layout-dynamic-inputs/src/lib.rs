//! GNU per-input dynamic relocation contributions, only for distinguishing selectors.
#![forbid(unsafe_code)]
use anyhow::Result;
use bald_dynamic_reloc_inputs::Group;
use bald_elf_types::{Arch, SHF_ALLOC, SHT_CREL, SHT_REL, SHT_RELA};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_script::{Contrib, ContribRank};
use bald_layout_placement::Placement;
use bald_layout_script_types::{OutSecs, ScriptBindings};
use bald_script_sections::{Place, Sections};
fn rank(place: Option<Place<'_>>) -> Option<bald_script_sections::InputSpecId> {
    if let Some(Place::Into { rank, .. }) = place {
        Some(rank)
    } else {
        None
    }
}
fn selectors(script: &Sections) -> Vec<&bald_script_sections::InputSpec> {
    let a = rank(script.place(script.linker_file(), b".rela.dyn", SHF_ALLOC));
    let b = rank(script.place(script.linker_file(), b".rel.dyn", SHF_ALLOC));
    script
        .commands()
        .iter()
        .flat_map(|c| c.input_specs())
        .filter(|s| {
            if Some(s.rank) == a || Some(s.rank) == b {
                return false;
            }
            s.sections.iter().any(|p| {
                let text = p.expression_bytes();
                let end = text
                    .iter()
                    .position(|c| matches!(c, b'*' | b'?' | b'[' | b'\\'))
                    .unwrap_or(text.len());
                let prefix = &text[..end];
                prefix.starts_with(b".rel") || b".rel".starts_with(prefix)
            })
        })
        .collect()
}
pub fn prepare<'a>(
    storage: &'a LinkStorage,
    script: &Sections,
    files: &[FileRef<'a>],
    placements: &mut [&mut [Placement]],
    outsecs: &mut OutSecs,
    contribs: &mut Vec<Contrib<'a>>,
) -> Result<()> {
    let selectors = selectors(script);
    if selectors.is_empty() {
        return Ok(());
    }
    let bindings = ScriptBindings::new(Some(script));
    let rela_pool = script.place(script.linker_file(), b".rela.dyn", SHF_ALLOC);
    let rel_pool = script.place(script.linker_file(), b".rel.dyn", SHF_ALLOC);
    for (fi, obj) in files.iter().enumerate() {
        let Some(arch) = Arch::from_machine_class(obj.e_machine, obj.elf32) else {
            continue;
        };
        let sh_type = if arch.uses_rela() { SHT_RELA } else { SHT_REL };
        let prefix = if arch.uses_rela() {
            b".rela".as_slice()
        } else {
            b".rel".as_slice()
        };
        // Section names can share suffixes in shstrtab. A missing literal
        // target substring proves that this file cannot contribute to an
        // exact selector, without walking its relocation headers at all.
        if !selectors.iter().any(|spec| {
            spec.sections.iter().any(|pattern| {
                pattern.exact_name().is_none_or(|name| {
                    name.strip_prefix(prefix)
                        .is_some_and(|target| memchr::memmem::find(obj.shstrtab, target).is_some())
                })
            })
        }) {
            continue;
        }

        for (ri, reloc) in obj
            .sections
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
        {
            let target = reloc.sh_info as usize;
            let Some(section) = obj
                .sections
                .get(target)
                .filter(|s| s.sh_flags & SHF_ALLOC != 0)
            else {
                continue;
            };
            if placements[fi][target].out_sec.output_section().is_none() {
                continue;
            }
            let target_name = obj.section_name(section);
            // Match exact names and literal prefixes without constructing or
            // classifying every pooled input when a specific selector is absent.
            if !selectors.iter().any(|spec| {
                spec.matches_flags(SHF_ALLOC)
                    && spec.sections.iter().any(|pattern| {
                        if let Some(exact) = pattern.exact_name() {
                            exact.len() == prefix.len() + target_name.len()
                                && exact.starts_with(prefix)
                                && exact[prefix.len()..] == *target_name
                        } else {
                            let text = pattern.expression_bytes();
                            let end = text
                                .iter()
                                .position(|c| matches!(c, b'*' | b'?' | b'[' | b'\\'))
                                .unwrap_or(text.len());
                            let literal = &text[..end];
                            let common = literal.len().min(prefix.len());
                            literal[..common] == prefix[..common]
                                && (literal.len() <= prefix.len()
                                    || target_name.starts_with(&literal[prefix.len()..]))
                        }
                    })
            }) {
                continue;
            }
            let original = obj.section_name(reloc);
            let name = if original.len() == prefix.len() + target_name.len()
                && original.starts_with(prefix)
                && original.ends_with(target_name)
            {
                std::borrow::Cow::Borrowed(original)
            } else {
                std::borrow::Cow::Owned([prefix, target_name].concat())
            };
            let place = script.place(obj.origin.source(obj.name), &name, SHF_ALLOC);
            let pool = if sh_type == SHT_RELA {
                rela_pool
            } else {
                rel_pool
            };
            if place.is_none() || place == pool {
                continue;
            }
            let table = InputSectionId::from_usize_unchecked(fi, ri);
            let output = if let Some(Place::Into {
                name: into, rank, ..
            }) = place
            {
                let command = bindings
                    .command(rank)
                    .expect("input spec has output command");
                let output = outsecs.get_script_sec(into, SHF_ALLOC, sh_type, command);
                let align = arch.word_size();
                outsecs.secs[output].align = outsecs.secs[output].align.max(align);
                outsecs.secs[output].entsize = arch.reloc_entry_size();
                placements[fi][ri] = Placement {
                    out_sec: output.into(),
                    offset: 0,
                };
                let name = storage.retain(name.into_owned());
                contribs.push(Contrib {
                    out_sec: output,
                    rank: ContribRank::named(rank)?,
                    name: name.as_slice(),
                    section: table,
                    align,
                    advance: 0,
                });
                Some(output)
            } else {
                None
            };
            outsecs.dynamic_relocations.push(Group {
                table,
                target: InputSectionId::from_usize_unchecked(fi, target),
                output,
                present: false,
                relative: 0,
                symbolic: 0,
            });
        }
    }
    Ok(())
}

/// Add deferred relocation inputs before the normal script ordering pass.
#[expect(clippy::too_many_arguments)]
pub fn order<'a>(
    storage: &'a LinkStorage,
    placements: &mut [&mut [Placement]],
    script: &Sections,
    outsecs: &mut OutSecs,
    contribs: &mut Vec<Contrib<'a>>,
    page_size: u64,
    files: &[FileRef<'a>],
    link_order: &[InputSectionId],
    mode: (bool, bool, bald_layout_bin_names::SyntheticNotes),
) -> Result<Vec<bald_layout_script_types::ScriptSecPlan>> {
    if !mode.0 && !mode.1 {
        prepare(storage, script, files, placements, outsecs, contribs)?;
    }
    bald_layout_bin_script::apply_script_order(
        script, outsecs, contribs, page_size, files, link_order, mode,
    )
}

/// Authenticated data records are emitted outside the ordinary relative prefix.
pub fn count_authenticated(
    groups: &mut Option<Box<Vec<Group>>>,
    binding: bald_pauth_data::Binding<'_, '_>,
    sites: &bald_layout_types::AuthDataSites,
) -> Result<()> {
    let Some(groups) = groups.as_deref_mut() else {
        return Ok(());
    };
    for (file, entries) in sites {
        let object = &binding.files[file.index()];
        for site in entries {
            let Some(group) = groups
                .iter_mut()
                .find(|g| g.target == InputSectionId::new(*file, site.section()))
            else {
                continue;
            };
            let relas = object.relas_for(site.section().index())?;
            let rela = relas.at(site.relocation().index());
            if binding.classify(bald_input_types::InputSymbolId::new(
                *file,
                bald_input_types::SymbolId::from_u32(rela.sym()),
            )) != bald_pauth_data::Kind::Null
            {
                group.present = true;
                group.symbolic += 1;
            }
        }
    }
    Ok(())
}
