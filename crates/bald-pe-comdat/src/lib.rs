use bald_pe_names::names;
use bald_pe_write_types::{InputSectionId, InputSectionRef};

use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
#[cfg(test)]
use bald_coff_types::IMAGE_FILE_MACHINE_AMD64;
use bald_coff_types::{
    IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_ASSOCIATIVE, IMAGE_COMDAT_SELECT_EXACT_MATCH,
    IMAGE_COMDAT_SELECT_LARGEST, IMAGE_COMDAT_SELECT_NODUPLICATES, IMAGE_COMDAT_SELECT_SAME_SIZE, IMAGE_SCN_LNK_COMDAT,
    IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

/// A COMDAT section's role: a selectable leader keyed by its leader symbol, or
/// a section associated with another (kept iff the parent is kept).
#[derive(Clone, Copy)]
pub enum Comdat<'a> {
    /// Rejected by pre-LTO selection; never reconsider after optimization.
    Discarded,
    /// An earlier winner displaced later: local symbols still address its bytes.
    LocalOnly {
        key: &'a [u8],
    },
    /// An associated section of an earlier, displaced winner; retain only local identities.
    LocalOnlyAssociative {
        parent: InputSectionId,
    },
    Leader {
        key: &'a [u8],
        selection: u8,
    },
    Associative {
        parent: InputSectionId,
    },
    /// LLVM private-linkage data: a COMDAT with a local (rather than external)
    /// leader. Its identity is object-local, so it is always independently kept.
    Unique,
}

impl Comdat<'_> {
    /// Only the COMDAT leader is replaced; other external aliases still name
    /// the earlier contribution and retain ordinary duplicate diagnostics.
    pub fn replaces_name(self, name: &[u8]) -> bool {
        matches!(self, Self::LocalOnly { key } if key == name) || matches!(self, Self::LocalOnlyAssociative { .. })
    }
}

/// Classify each of an object's sections that participates in a COMDAT. The
/// section-definition symbol (a static symbol with an aux record) carries the
/// selection; the COMDAT's identity is the *next* symbol — its leader (e.g.
/// the inline function or vtable). Associative sections point at their parent
/// section via the aux `Number` field.
/// Probe codegen can lower an IR alias leader to a weak external whose
/// private fallback names the real COMDAT. Restore its public selection key.
pub fn lto_roles<'a>(objects: &'a [CoffObject<'_>], probes: &[usize]) -> Result<Vec<Vec<Option<Comdat<'a>>>>> {
    let mut roles = objects.iter().map(comdat_info).collect::<Result<Vec<_>>>()?;
    for &index in probes {
        let object = &objects[index];
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                continue;
            }
            let Some((target, _)) = object.weak_external(bald_coff_types::SymbolId::from_usize_unchecked(symbol_index))
            else {
                continue;
            };
            let target = &object.symbols[target.index()];
            let Some(section) = usize::try_from(target.section_number).ok().and_then(|n| n.checked_sub(1)) else {
                continue;
            };
            if let Some(Comdat::Leader { key, selection }) = roles[index][section]
                && selection != IMAGE_COMDAT_SELECT_NODUPLICATES
                && key == object.symbol_name(target)
                && key.starts_with(b".weak.")
            {
                roles[index][section] = Some(Comdat::Leader { key: object.symbol_name(symbol), selection });
            }
        }
    }
    Ok(roles)
}

pub fn comdat_info<'a>(o: &'a CoffObject) -> Result<Vec<Option<Comdat<'a>>>> {
    let mut info: Vec<Option<Comdat<'a>>> = vec![None; o.sections.len()];
    if !o.sections.iter().any(|section| section.characteristics & IMAGE_SCN_LNK_COMDAT != 0) {
        return Ok(info);
    }
    // GNU COFF can put all section definitions before all leaders. Build its
    // per-section fallback index only if the usual adjacent leader is absent.
    let mut fallback_leaders = None;
    for (i, sym) in o.symbols.iter().enumerate() {
        if sym.aux_count == 0
            || sym.section_number <= 0
            || sym.storage_class != IMAGE_SYM_CLASS_STATIC
            || sym.value != 0
            || sym.sym_type != 0
        {
            continue;
        }
        let sidx = sym.section_number as usize - 1;
        if sidx >= o.sections.len() || o.sections[sidx].characteristics & IMAGE_SCN_LNK_COMDAT == 0 {
            continue;
        }
        let aux = o
            .first_aux_record(i)
            .with_context(|| format!("{}: COMDAT section {sidx} has no auxiliary record", o.name))?;
        if let Some(Some(keep)) = o.selected_comdats.get(sidx) {
            info[sidx] = Some(if *keep { Comdat::Unique } else { Comdat::Discarded });
            continue;
        }
        if info[sidx].is_some() {
            bail!("{}: COMDAT section {} has multiple section-definition symbols", o.name, sidx + 1);
        }
        let selection = aux[14];
        if selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE {
            // Only bigobj's 20-byte aux record has a high half (bytes
            // 16-17); in an ordinary 18-byte one those bytes are padding.
            let high = if aux.len() >= 20 { [aux[16], aux[17]] } else { [0, 0] };
            let parent = u32::from_le_bytes([aux[12], aux[13], high[0], high[1]]) as usize;
            if parent == 0 || parent > o.sections.len() || parent - 1 == sidx {
                bail!("{}: COMDAT section {} has invalid associative parent {}", o.name, sidx + 1, parent);
            }
            info[sidx] = Some(Comdat::Associative { parent: InputSectionId::from_usize_unchecked(parent - 1) });
        } else if matches!(
            selection,
            IMAGE_COMDAT_SELECT_NODUPLICATES
                | IMAGE_COMDAT_SELECT_ANY
                | IMAGE_COMDAT_SELECT_SAME_SIZE
                | IMAGE_COMDAT_SELECT_EXACT_MATCH
                | IMAGE_COMDAT_SELECT_LARGEST
                | 7 // IMAGE_COMDAT_SELECT_NEWEST: BFD keeps the first; LLD rejects below.
        ) {
            // LLVM/MSVC normally place the external leader immediately after
            // the section-definition symbol and its aux record. GNU COFF puts
            // all section definitions in one block and the external leaders
            // later, so fall back to the first external defined in this same
            // section. GNU unwind fragments (`.xdata$func`/`.pdata$func`) have
            // no external symbol at all; for those the unique full section
            // name is the COMDAT key.
            let leader_idx = i + 1 + sym.aux_count as usize;
            let immediate = o.symbols.get(leader_idx).filter(|leader| {
                leader.section_number as usize == sidx + 1 && leader.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            });
            let leader = if let Some(leader) = immediate {
                Some(leader)
            } else {
                let leaders = fallback_leaders.get_or_insert_with(|| {
                    // COFF symbol counts are u32; MAX cannot be a valid index.
                    // Keep the cold per-section fallback compact instead of a
                    // 24-byte (Option<usize>, bool) tuple for every section.
                    let mut index = vec![(u32::MAX, false); o.sections.len()];
                    for (symbol_index, symbol) in o.symbols.iter().enumerate() {
                        if symbol.section_number <= 0 {
                            continue;
                        }
                        let Some((external, local)) = index.get_mut(symbol.section_number as usize - 1) else {
                            continue;
                        };
                        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && *external == u32::MAX {
                            *external = u32::try_from(symbol_index).expect("COFF symbol index fits u32");
                        } else if matches!(
                            symbol.storage_class,
                            IMAGE_SYM_CLASS_STATIC | bald_coff_types::IMAGE_SYM_CLASS_LABEL
                        ) && symbol.aux_count == 0
                        {
                            *local = true;
                        }
                    }
                    index
                });
                (leaders[sidx].0 != u32::MAX).then(|| &o.symbols[leaders[sidx].0 as usize])
            };
            let key = if let Some(leader) = leader {
                o.symbol_name(leader)
            } else if o.symbols.get(leader_idx).is_some_and(|leader| {
                leader.section_number as usize == sidx + 1
                    && matches!(leader.storage_class, IMAGE_SYM_CLASS_STATIC | bald_coff_types::IMAGE_SYM_CLASS_LABEL)
                    && leader.aux_count == 0
            }) || fallback_leaders.as_ref().is_some_and(|index| index[sidx].1)
            {
                // Clang private constants and MSVC static functions can have
                // local leaders; MSVC may place them after all section records.
                // Their identities cannot collide across objects.
                info[sidx] = Some(Comdat::Unique);
                continue;
            } else if matches!(
                o.section_name_at(sidx),
                // GNU's per-function fragments (.pdata$, .xdata$, and the
                // DWARF .eh_frame$ and .debug_frame$): their suffix names the
                // function.
                name if name.starts_with(b".gnu.linkonce.") || name.contains(&b'$') && !name.starts_with(b".text$")
            ) {
                o.section_name_at(sidx)
            } else {
                bail!("{}: COMDAT section {} has no external leader symbol", o.name, sidx + 1);
            };
            if key.is_empty() {
                bail!("{}: COMDAT section {} has an empty key", o.name, sidx + 1);
            }
            info[sidx] = Some(Comdat::Leader { key, selection });
        } else {
            return Err(bald_error::unsupported(format!(
                "{}: COMDAT section {} has unsupported selection {}",
                o.name,
                sidx + 1,
                selection
            )));
        }
    }
    // GNU PE objects do not consistently emit section-definition symbols for
    // per-function unwind fragments. Their `$` suffix still names the owning
    // `.text$...` COMDAT exactly, so model `.pdata$...` and `.xdata$...` as
    // associative with that code section. This also strengthens GNU objects
    // that encode these fragments as independent ANY COMDATs: the unwind
    // record must follow the selected function body. Build the suffix index
    // lazily: most MSVC objects do not need this fallback, while repeatedly
    // scanning a large Clang/GNU object here would make this pass quadratic.
    let mut text_sections = None;
    for (section, role) in info.iter_mut().enumerate() {
        if o.sections[section].characteristics & IMAGE_SCN_LNK_COMDAT == 0 {
            continue;
        }
        let name = o.section_name_at(section);
        // A suffix is only a GNU fallback. MSVC also uses .xdata$x for
        // independently keyed RTTI records; never replace their real leader
        // or an explicit associative parent with a coincidentally named code
        // section.
        if matches!(role, Some(Comdat::Leader { key, .. }) if *key != name)
            || matches!(role, Some(Comdat::Associative { .. }))
        {
            continue;
        }
        // GNU's DWARF fragments (`.eh_frame$...`, `.debug_frame$...`) follow
        // their function the same way, and may have no symbol at all.
        let gnu_fragment = !name.starts_with(b".pdata$")
            && !name.starts_with(b".xdata$")
            && !name.starts_with(b".text$")
            && role.as_ref().is_none_or(|role| matches!(role, Comdat::Leader { key, .. } if *key == name));
        let suffix = name
            .strip_prefix(b".pdata$")
            .or_else(|| name.strip_prefix(b".xdata$"))
            .or_else(|| gnu_fragment.then(|| name.iter().position(|&c| c == b'$').map(|at| &name[at + 1..])).flatten());
        let Some(suffix) = suffix else {
            continue;
        };
        let text_sections = text_sections.get_or_insert_with(|| {
            let mut sections = FxHashMap::default();
            for (section, _) in o.sections.iter().enumerate() {
                if let Some(suffix) = o.section_name_at(section).strip_prefix(b".text$") {
                    sections.entry(suffix).or_insert(section);
                }
            }
            sections
        });
        if let Some(&parent) = text_sections.get(suffix) {
            *role = Some(Comdat::Associative { parent: InputSectionId::from_usize_unchecked(parent) });
        } else if role.is_none() && gnu_fragment {
            // GNU ld's link-once rule: one section of each name survives.
            *role = Some(Comdat::Leader { key: name, selection: 2 });
        }
    }
    for (section, (header, role)) in o.sections.iter().zip(&info).enumerate() {
        if header.characteristics & IMAGE_SCN_LNK_COMDAT != 0 && role.is_none() {
            bail!("{}: COMDAT section {} has no valid section-definition symbol", o.name, section + 1);
        }
    }
    for (role, selected) in info.iter_mut().zip(&o.selected_comdats) {
        if let Some(keep) = selected {
            *role = Some(if *keep { Comdat::Unique } else { Comdat::Discarded });
        }
    }
    Ok(info)
}

#[derive(Clone, Copy)]
struct ComdatWinner {
    input: InputSectionRef,
    selection: u8,
}

fn merge_comdat(
    previous: &mut ComdatWinner,
    mut candidate: ComdatWinner,
    objects: &[CoffObject],
    info: &[Vec<Option<Comdat>>],
    mingw: bool,
) -> Result<()> {
    // ANY retains the first definition without inspecting either contribution.
    // Avoid chasing section metadata for the common duplicate-template case.
    if previous.selection == IMAGE_COMDAT_SELECT_ANY && candidate.selection == IMAGE_COMDAT_SELECT_ANY {
        return Ok(());
    }
    let object = &objects[candidate.input.object().index()];
    let section_index = candidate.input.section().index();
    let Some(Comdat::Leader { key, .. }) = info[candidate.input.object().index()][section_index] else {
        unreachable!()
    };
    let previous_object = previous.input.object().index();
    let previous_section = previous.input.section().index();
    // MSVC uses ANY for /GR- vftables and LARGEST for /GR. Mixed
    // RTTI settings are valid; use LARGEST regardless of input order.
    if matches!(
        (previous.selection, candidate.selection),
        (IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_LARGEST) | (IMAGE_COMDAT_SELECT_LARGEST, IMAGE_COMDAT_SELECT_ANY)
    ) {
        previous.selection = IMAGE_COMDAT_SELECT_LARGEST;
        candidate.selection = IMAGE_COMDAT_SELECT_LARGEST;
    }
    // GCC marks typeinfo SAME_SIZE where clang writes ANY. lld in MinGW mode
    // merges the two as SAME_SIZE, including the auxiliary-length fallback.
    if mingw
        && matches!(
            (previous.selection, candidate.selection),
            (IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_SAME_SIZE)
                | (IMAGE_COMDAT_SELECT_SAME_SIZE, IMAGE_COMDAT_SELECT_ANY)
        )
    {
        previous.selection = IMAGE_COMDAT_SELECT_SAME_SIZE;
        candidate.selection = IMAGE_COMDAT_SELECT_SAME_SIZE;
    }
    if previous.selection != candidate.selection {
        bail!(
            "conflicting COMDAT selection for `{}`: {} in {} and {} in {}",
            String::from_utf8_lossy(key),
            previous.selection,
            objects[previous_object].name,
            candidate.selection,
            object.name
        );
    }
    let old = &objects[previous_object].sections[previous_section];
    let new = &object.sections[section_index];
    match candidate.selection {
        IMAGE_COMDAT_SELECT_NODUPLICATES => bail!(
            "duplicate COMDAT `{}` in {} and {}",
            String::from_utf8_lossy(key),
            objects[previous_object].name,
            object.name
        ),
        IMAGE_COMDAT_SELECT_ANY => {}
        IMAGE_COMDAT_SELECT_SAME_SIZE => {
            let auxiliary_length = |object: &CoffObject<'_>, section: usize| {
                object.symbols.iter().enumerate().find_map(|(i, symbol)| {
                    (symbol.storage_class == IMAGE_SYM_CLASS_STATIC
                        && symbol.section_number == (section + 1) as i32
                        && symbol.value == 0
                        && symbol.sym_type == 0)
                        .then(|| object.first_aux_record(i))
                        .flatten()
                        .map(|aux| u32::from_le_bytes(aux[..4].try_into().unwrap()))
                })
            };
            if old.size_of_raw_data != new.size_of_raw_data
                && !(mingw
                    && auxiliary_length(object, section_index).is_some_and(|length| {
                        auxiliary_length(&objects[previous_object], previous_section) == Some(length)
                    }))
            {
                bail!(
                    "COMDAT `{}` has different sizes in {} ({}) and {} ({})",
                    String::from_utf8_lossy(key),
                    objects[previous_object].name,
                    old.size_of_raw_data,
                    object.name,
                    new.size_of_raw_data
                );
            }
        }
        IMAGE_COMDAT_SELECT_EXACT_MATCH => {
            if old.size_of_raw_data != new.size_of_raw_data
                || object.section_data(new) != objects[previous_object].section_data(old)
            {
                bail!(
                    "COMDAT `{}` has different contents in {} and {}",
                    String::from_utf8_lossy(key),
                    objects[previous_object].name,
                    object.name
                );
            }
        }
        IMAGE_COMDAT_SELECT_LARGEST => {
            if new.size_of_raw_data > old.size_of_raw_data {
                *previous = candidate;
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// Select every leader before output placement. This is necessarily a
/// separate pass: IMAGE_COMDAT_SELECT_LARGEST may replace an earlier input,
/// and all associative sections must follow the final winner rather than the
/// first candidate encountered. `mingw` (a GNU-style link) merges ANY with
/// SAME_SIZE as lld's MinGW mode does; lld-link refuses the mix. Given
/// `force_multiple` (`/FORCE:MULTIPLE`), a duplicate that selection rejects
/// leaves the first copy in place and is reported there, as lld-link does.
pub fn select_comdats(
    objects: &[CoffObject],
    info: &[Vec<Option<Comdat>>],
    mingw: bool,
    force_multiple: Option<&mut Vec<String>>,
) -> Result<Vec<Vec<bool>>> {
    select_comdats_policy(objects, info, mingw, force_multiple, None, None)
}
/// GNU ld keeps the first copy and warns on size/content mismatches.
pub fn select_comdats_gnu(
    objects: &[CoffObject],
    info: &[Vec<Option<Comdat>>],
    force_multiple: Option<&mut Vec<String>>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Vec<bool>>> {
    select_comdats_policy(objects, info, true, force_multiple, Some(warnings), None)
}
/// LLD preserves local identities of contributions that won when read and
/// were displaced later. Their external definitions still bind the final winner.
pub fn select_with_displaced<'a>(
    objects: &[CoffObject<'a>],
    info: &mut [Vec<Option<Comdat<'a>>>],
    mingw: bool,
    force_multiple: Option<&mut Vec<String>>,
) -> Result<(Vec<Vec<bool>>, Vec<InputSectionRef>)> {
    let mut displaced = Vec::new();
    let mut kept = select_comdats_policy(objects, info, mingw, force_multiple, None, Some(&mut displaced))?;
    if displaced.is_empty() {
        return Ok((kept, displaced));
    }
    for &input in &displaced {
        let oi = input.object().index();
        let si = input.section().index();
        if let Some(Comdat::Leader { key, .. }) = info[oi][si] {
            info[oi][si] = Some(Comdat::LocalOnly { key });
        }
        kept[oi][si] = true;
    }
    // Only objects holding a displaced leader change: the others' kept bits
    // and roles are as the selection above resolved them, and resolving is
    // idempotent (Chromium: every object twice took 350 ms). Those objects
    // in parallel; the newly displaced sections follow in object order, and
    // so does any error.
    let mut changed = vec![false; objects.len()];
    for input in &displaced {
        changed[input.object().index()] = true;
    }
    let associated: Vec<Result<Vec<InputSectionRef>>> = (objects.par_iter().zip(info.par_iter_mut()))
        .zip(kept.par_iter_mut())
        .enumerate()
        .filter(|(oi, _)| changed[*oi])
        .map(|(oi, ((object, roles), selected))| {
            resolve_comdat_associations(object, roles, selected)?;
            // Preserve local references to displaced contributions without letting
            // their associative external definitions compete with the new group.
            let mut local = roles.iter().map(|role| matches!(role, Some(Comdat::LocalOnly { .. }))).collect::<Vec<_>>();
            resolve_comdat_associations(object, roles, &mut local)?;
            let mut displaced = Vec::new();
            for (si, (role, local)) in roles.iter_mut().zip(local).enumerate() {
                if local && let Some(Comdat::Associative { parent }) = *role {
                    *role = Some(Comdat::LocalOnlyAssociative { parent });
                    displaced.push(InputSectionRef::from_indices_unchecked(oi, si));
                }
            }
            Ok(displaced)
        })
        .collect();
    for more in associated {
        displaced.extend(more?);
    }
    Ok((kept, displaced))
}

fn select_comdats_policy(
    objects: &[CoffObject],
    info: &[Vec<Option<Comdat>>],
    mingw: bool,
    force_multiple: Option<&mut Vec<String>>,
    gnu: Option<&mut Vec<String>>,
    displaced: Option<&mut Vec<InputSectionRef>>,
) -> Result<Vec<Vec<bool>>> {
    let mut kept: Vec<Vec<bool>> = info
        .par_iter()
        .enumerate()
        .map(|(object, roles)| {
            roles
                .iter()
                .enumerate()
                .map(|(section, role)| {
                    if gnu.is_none() && matches!(role, Some(Comdat::Leader { selection: 7, .. })) {
                        return Err(bald_error::unsupported(format!(
                            "{}: COMDAT section {} has unsupported selection 7",
                            objects[object].name,
                            section + 1
                        )));
                    }
                    Ok(role.is_none() || matches!(role, Some(Comdat::Unique)))
                })
                .collect::<Result<Vec<_>>>()
        })
        .collect::<Result<Vec<_>>>()?;
    let groups: Vec<_> = info
        .par_iter()
        .enumerate()
        .map(|(object, roles)| {
            roles
                .iter()
                .enumerate()
                .filter_map(|(section, role)| {
                    let Some(Comdat::Leader { key, selection }) = role else {
                        return None;
                    };
                    Some((
                        *key,
                        ComdatWinner {
                            input: InputSectionRef::from_indices_unchecked(object, section),
                            selection: *selection,
                        },
                    ))
                })
                .collect()
        })
        .collect();
    // Each name's candidates retain input order even when independent names
    // are merged concurrently. Preserve the earliest input-order diagnostic.
    let error = std::sync::Mutex::new(None::<((usize, usize), anyhow::Error)>);
    let forced = std::sync::Mutex::new(Vec::new());
    let force = force_multiple.is_some();
    let displaced_inputs = std::sync::Mutex::new(Vec::new());
    let winners = names::NameMap::from_groups(&groups, |previous, candidate| {
        if gnu.is_some()
            && previous.selection != IMAGE_COMDAT_SELECT_NODUPLICATES
            && candidate.selection != IMAGE_COMDAT_SELECT_NODUPLICATES
        {
            if matches!(candidate.selection, IMAGE_COMDAT_SELECT_SAME_SIZE | IMAGE_COMDAT_SELECT_EXACT_MATCH) {
                let (old_object, old_section) = (previous.input.object().index(), previous.input.section().index());
                let (new_object, new_section) = (candidate.input.object().index(), candidate.input.section().index());
                let old = &objects[old_object].sections[old_section];
                let new = &objects[new_object].sections[new_section];
                if old.size_of_raw_data != new.size_of_raw_data
                    || candidate.selection == IMAGE_COMDAT_SELECT_EXACT_MATCH
                        && objects[old_object].section_data(old) != objects[new_object].section_data(new)
                {
                    forced.lock().unwrap().push((
                        (new_object, new_section),
                        format!(
                            "warning: duplicate section `{}` has different size/contents",
                            String::from_utf8_lossy(objects[new_object].section_name_at(new_section))
                        ),
                    ));
                }
            }
            return;
        }
        if previous.selection == IMAGE_COMDAT_SELECT_ANY && candidate.selection == IMAGE_COMDAT_SELECT_ANY {
            return;
        }
        let old_input = previous.input;
        if let Err(failure) = merge_comdat(previous, candidate, objects, info, mingw) {
            let position = (candidate.input.object().index(), candidate.input.section().index());
            if force {
                forced.lock().unwrap().push((position, failure.to_string()));
                return;
            }
            let mut error = error.lock().unwrap();
            if error.as_ref().is_none_or(|(old, _)| position < *old) {
                *error = Some((position, failure));
            }
        }
        if displaced.is_some() && previous.input != old_input {
            displaced_inputs.lock().unwrap().push(old_input);
        }
    });
    if let Some((_, error)) = error.into_inner().unwrap() {
        return Err(error);
    }
    if let Some(warnings) = gnu.or(force_multiple) {
        let mut forced = forced.into_inner().unwrap();
        forced.sort_unstable();
        warnings.extend(forced.into_iter().map(|(_, warning)| warning));
    }

    if winners.len() >= 16384 && rayon::current_num_threads() > 1 {
        let rows: Vec<_> = kept.iter_mut().map(|row| bald_parallel_write::SharedMut::new(row)).collect();
        winners.par_values().for_each(|winner| {
            // SAFETY: each section supplies exactly one leader key, so winners
            // have distinct input-section identities. All indices came from
            // the corresponding info rows used to allocate `kept` above.
            unsafe {
                rows[winner.input.object().index()].write(winner.input.section().index(), true);
            }
        });
    } else {
        for winner in winners.values() {
            kept[winner.input.object().index()][winner.input.section().index()] = true;
        }
    }
    // Associations never cross object boundaries. Resolve each object's
    // dropped sections and association chains independently, retaining input
    // order when selecting an error.
    let resolved: Vec<Result<()>> = kept
        .par_iter_mut()
        .zip(objects.par_iter())
        .zip(info.par_iter())
        .map(|((kept, object), roles)| resolve_comdat_associations(object, roles, kept))
        .collect();
    for result in resolved {
        result?;
    }
    if let Some(displaced) = displaced {
        *displaced = displaced_inputs.into_inner().unwrap();
    }
    Ok(kept)
}

fn resolve_comdat_associations(object: &CoffObject<'_>, roles: &[Option<Comdat<'_>>], kept: &mut [bool]) -> Result<()> {
    // Kept DWARF goes the way of its COMDAT, as GNU ld's linkonce does.
    for (section, keep) in kept.iter_mut().enumerate() {
        if object.is_droppable_section(section) && !object.is_kept_dwarf(section) {
            *keep = false;
        }
    }
    // Most associations point directly to leaders. Allocate traversal state
    // only for chains, and walk those iteratively so valid bigobj inputs do
    // not exhaust a worker's stack.
    let mut chain_state: Option<Vec<u8>> = None;
    let mut chain = Vec::new();
    for section in 0..roles.len() {
        let Some(Comdat::Associative { parent }) = roles[section] else {
            continue;
        };
        let parent = parent.index();
        // MSVC also associates initializer fragments with ordinary sections.
        // Those parents keep their normal liveness, which the child follows.
        if !matches!(roles[parent], Some(Comdat::Associative { .. })) {
            kept[section] = kept[parent];
            continue;
        }
        let state = chain_state.get_or_insert_with(|| vec![0; roles.len()]);
        let mut current = section;
        while state[current] != 2 {
            if state[current] == 1 {
                bail!("{}: associative COMDAT cycle reaches section {}", object.name, current + 1);
            }
            state[current] = 1;
            chain.push(current);
            let Some(Comdat::Associative { parent }) = roles[current] else {
                break;
            };
            let parent = parent.index();
            current = parent;
        }
        let keep = kept[current];
        for current in chain.drain(..) {
            kept[current] = keep;
            state[current] = 2;
        }
    }
    Ok(())
}

#[cfg(test)]
mod comdat_key_tests {
    use super::*;

    fn object_bytes(leader: &[u8], selection: u8, body: &[u8]) -> Vec<u8> {
        // Put the external leader at symbol zero, before its section record,
        // and provide no external leader for the GNU .pdata$ fallback key.
        let table = 20 + 2 * 40 + body.len();
        let strings = table + 5 * 18;
        let string_bytes = if leader.len() > 8 { leader.len() + 1 } else { 0 };
        let mut bytes = vec![0; strings + 4 + string_bytes];
        bytes[100..table].copy_from_slice(body);
        bytes[36..40].copy_from_slice(&(body.len() as u32).to_le_bytes());
        bytes[40..44].copy_from_slice(&100u32.to_le_bytes());
        bytes[..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&(table as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&5u32.to_le_bytes());
        for (section, name) in [b".text$a".as_slice(), b".pdata$x"].iter().enumerate() {
            let header = 20 + section * 40;
            bytes[header..header + name.len()].copy_from_slice(name);
            bytes[header + 36..header + 40].copy_from_slice(&IMAGE_SCN_LNK_COMDAT.to_le_bytes());
            let record = table + (1 + section * 2) * 18;
            bytes[record..record + name.len()].copy_from_slice(name);
            bytes[record + 12..record + 14].copy_from_slice(&((section + 1) as u16).to_le_bytes());
            bytes[record + 16] = IMAGE_SYM_CLASS_STATIC;
            bytes[record + 17] = 1;
            bytes[record + 18 + 14] = if section == 0 { selection } else { IMAGE_COMDAT_SELECT_ANY };
        }
        if leader.len() <= 8 {
            bytes[table..table + leader.len()].copy_from_slice(leader);
        } else {
            bytes[table + 4..table + 8].copy_from_slice(&4u32.to_le_bytes());
            bytes[strings + 4..strings + 4 + leader.len()].copy_from_slice(leader);
        }
        bytes[table + 12..table + 14].copy_from_slice(&1u16.to_le_bytes());
        bytes[table + 16] = IMAGE_SYM_CLASS_EXTERNAL;
        bytes[strings..strings + 4].copy_from_slice(&((4 + string_bytes) as u32).to_le_bytes());
        bytes
    }

    #[test]
    fn gnu_newest_keeps_first() {
        let bytes = [object_bytes(b"newest", 7, &[1]), object_bytes(b"newest", 7, &[2, 3])];
        let objects: Vec<_> = bytes.iter().map(|b| CoffObject::parse("newest", b).unwrap()).collect();
        let roles: Vec<_> = objects.iter().map(|o| comdat_info(o).unwrap()).collect();
        let mut warnings = Vec::new();
        let kept = select_comdats_gnu(&objects, &roles, None, &mut warnings).unwrap();
        assert!(kept[0][0]);
        assert!(!kept[1][0]);
        assert!(warnings.is_empty());
        assert!(select_comdats(&objects, &roles, false, None).is_err());
    }

    #[test]
    fn ordinary_coff_associative_parent_ignores_aux_padding() {
        let mut bytes = object_bytes(b"first", IMAGE_COMDAT_SELECT_ANY, &[]);
        let aux = 20 + 2 * 40 + 4 * 18;
        bytes[aux + 12..aux + 14].copy_from_slice(&1u16.to_le_bytes());
        bytes[aux + 14] = IMAGE_COMDAT_SELECT_ASSOCIATIVE;
        bytes[aux + 16..aux + 18].copy_from_slice(&[0xff, 0xff]);
        let object = CoffObject::parse("object".to_string(), &bytes).unwrap();
        let Some(Comdat::Associative { parent }) = comdat_info(&object).unwrap()[1] else {
            panic!("missing associative section")
        };
        assert_eq!(parent.index(), 0);
    }

    #[test]
    fn nonadjacent_symbol_zero_and_section_keys_stay_object_local() {
        let bytes = [
            object_bytes(b"first", IMAGE_COMDAT_SELECT_ANY, &[]),
            object_bytes(b"a_long_external_leader", IMAGE_COMDAT_SELECT_ANY, &[]),
            object_bytes(b"first", IMAGE_COMDAT_SELECT_ANY, &[]),
        ];
        let objects: Vec<_> = bytes
            .iter()
            .enumerate()
            .map(|(i, bytes)| CoffObject::parse(format!("object-{i}"), bytes).unwrap())
            .collect();
        let roles: Vec<_> = objects.iter().map(|o| comdat_info(o).unwrap()).collect();
        for (i, expected) in [b"first".as_slice(), b"a_long_external_leader", b"first"].iter().enumerate() {
            let Some(Comdat::Leader { key, .. }) = roles[i][0] else { panic!("missing symbol leader") };
            assert_eq!(key, *expected);
            let Some(Comdat::Leader { key, .. }) = roles[i][1] else { panic!("missing section leader") };
            assert_eq!(key, b".pdata$x");
        }
        assert_eq!(
            select_comdats(&objects, &roles, false, None).unwrap(),
            [vec![true, true], vec![true, false], vec![false, false]]
        );
    }

    #[test]
    fn any_duplicates_still_allow_later_largest_promotion() {
        let any = IMAGE_COMDAT_SELECT_ANY;
        let largest = IMAGE_COMDAT_SELECT_LARGEST;
        for (cases, winner) in [
            (vec![(any, 7), (any, 9), (largest, 8)], 2),
            (vec![(any, 4), (largest, 1), (any, 3)], 0),
            (vec![(any, 1), (largest, 2), (any, 3)], 2),
            (vec![(largest, 4), (any, 2), (any, 3)], 0),
        ] {
            let bytes: Vec<_> =
                cases.iter().map(|&(selection, size)| object_bytes(b"mixed", selection, &vec![0x90; size])).collect();
            let objects: Vec<_> = bytes
                .iter()
                .enumerate()
                .map(|(i, bytes)| CoffObject::parse(format!("mixed-{i}"), bytes).unwrap())
                .collect();
            let roles: Vec<_> = objects.iter().map(|o| comdat_info(o).unwrap()).collect();
            let kept = select_comdats(&objects, &roles, false, None).unwrap();
            assert_eq!(kept.iter().position(|sections| sections[0]), Some(winner));
            assert_eq!(kept.iter().filter(|sections| sections[0]).count(), 1);
        }
    }

    #[test]
    fn mingw_merges_any_with_same_size_and_lld_link_refuses_it() {
        let any = IMAGE_COMDAT_SELECT_ANY;
        let same = IMAGE_COMDAT_SELECT_SAME_SIZE;
        for cases in [[same, any, same], [any, same, same]] {
            let bytes: Vec<_> =
                cases.iter().map(|&selection| object_bytes(b"typeinfo", selection, &[0x90; 4])).collect();
            let objects: Vec<_> = bytes
                .iter()
                .enumerate()
                .map(|(i, bytes)| CoffObject::parse(format!("ti-{i}"), bytes).unwrap())
                .collect();
            let roles: Vec<_> = objects.iter().map(|o| comdat_info(o).unwrap()).collect();
            let kept = select_comdats(&objects, &roles, true, None).unwrap();
            assert_eq!(kept.iter().position(|sections| sections[0]), Some(0));
            let error = select_comdats(&objects, &roles, false, None).unwrap_err();
            assert!(error.to_string().contains("conflicting COMDAT selection"));
        }
    }
}
