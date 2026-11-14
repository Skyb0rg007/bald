//! Consume exact numeric-route proofs and repair the affected reference frontier.
use crate::key;
use bald_elf_incr_cet_state::{Overrides, Record, Target};
use bald_elf_incr_endbr_codec::{Member, decode};
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::{FieldWrite, PatchMode};
use bald_input_cache_state::CacheRead;
use bald_relink_reuse::Session;
use bald_relink_state_map::Tree;
use std::collections::BTreeMap;
pub struct Changes {
    pub old: BTreeMap<u64, Target>,
    pub members: BTreeMap<usize, Vec<Member>>,
}
pub struct Context<'cache, 'view> {
    pub cache: CacheRead<'cache>,
    pub session: &'view Session,
    pub image: &'view [u8],
    pub pad: [u8; 4],
    pub nop: [u8; 4],
    pub threading: bool,
    pub scalar_graph_fixed: bool,
}
pub fn prepare(
    context: Context<'_, '_>,
    plan: &mut FastPatchPlan,
    tree: &mut Tree<'_>,
    overrides: &mut Overrides<'_>,
) -> Option<Changes> {
    let Context { cache, session, image, pad, nop, threading, scalar_graph_fixed } = context;
    let mut result = Changes { old: BTreeMap::new(), members: BTreeMap::new() };
    if plan.output.files.iter().all(|file| file.route_changes.is_empty()) {
        return Some(result);
    }
    // Scalar edits share one checked image table across every changed field.
    let image_headers = std::cell::LazyCell::new(|| bald_elf_image_headers::section_table(image).ok());
    let pie = std::cell::LazyCell::new(|| pie_image(image));
    let loaded = cache.loaded()?;
    let mut deltas = BTreeMap::<u64, i128>::new();
    let mut scalar_writes = BTreeMap::<usize, Vec<FieldWrite>>::new();
    for (fi, file) in plan.output.files.iter().enumerate() {
        if file.route_changes.is_empty() {
            continue;
        }
        let old_path = plan
            .cache
            .rename
            .as_ref()
            .and_then(|rename| rename.renamed.iter().find(|(_, new)| new == &file.path).map(|(old, _)| old.as_str()))
            .unwrap_or(&file.path);
        let placement = bald_elf_incr_geometry::current(cache, old_path, file)?;
        let at = file.note_chash_off.checked_sub(loaded.notes_off)?;
        let hash = u64::from_le_bytes(loaded.notes.get(at..at.checked_add(8)?)?.try_into().ok()?);
        let mut members = decode(&session.retained(key(loaded.generation, placement.key, hash))?)?;
        let mut consumed = 0;
        for member in &mut members {
            let path =
                if member.name.is_empty() { old_path.to_owned() } else { format!("{old_path}({})", member.name) };
            let patch = loaded.index.get(path.as_bytes())?.patch;
            let blob = (patch.as_ptr() as usize).checked_sub(loaded.base)?;
            let old_blob = bald_input_cache_fingerprint::decode_patch_blob(patch)?;
            let changes: Vec<_> = file.route_changes.iter().filter(|change| change.blob_offset == blob).collect();
            if changes.is_empty() {
                continue;
            }
            let loader_data = std::cell::LazyCell::new(|| {
                bald_elf_incr_loader::load(session, loaded.generation, old_path, &member.name)
            });
            let loader = std::cell::LazyCell::new(|| bald_elf_incr_loader::View::parse(loader_data.as_deref()?));
            let mut insertions = Vec::new();
            let data = if member.name.is_empty() {
                &file.data[..]
            } else {
                let source = file.member_drifts.as_ref()?.iter().find(|source| source.path == path)?;
                file.data.get(source.data.clone())?
            };
            let view = bald_elf64_view::Elf64View::parse(data).ok()?;
            if view.machine() != bald_elf_types::EM_X86_64 {
                return None;
            }
            let mut tables = BTreeMap::new();
            let mut survivors = BTreeMap::new();
            for header in view.sections() {
                if header.section_type() == bald_elf_types::SHT_RELA {
                    let body = data.get(header.file_range(data.len())?)?;
                    if !body.len().is_multiple_of(24) || tables.insert(header.info(), body).is_some() {
                        return None;
                    }
                }
            }
            for change in changes {
                let ri = member.references.binary_search_by_key(&(change.section, change.ordinal), |reference| {
                    (reference.section, reference.ordinal)
                });
                let table = tables.get(&change.section)?;
                let offset = (change.ordinal as usize).checked_mul(24)?;
                let row = table.get(offset..offset.checked_add(24)?)?;
                let snapshot = old_blob.relocation_snapshot(bald_input_types::SectionId::from_u32(change.section))?;
                let old_row = snapshot.bytes.get(offset..offset.checked_add(24)?)?;
                let executable = view.section(change.section as usize)?.flags() & bald_elf_types::SHF_EXECINSTR != 0;
                if !plan.output.lld
                    && old_blob.out_symtab_off != 0
                    && view.section(change.section as usize)?.flags() & bald_elf_types::SHF_ALLOC != 0
                    && (*pie)?
                    && hidden_call_changed(member, old_row, row)?
                {
                    // The numeric proof preserves addresses, not GNU's binding
                    // change when a hidden target gains or loses a PLT call.
                    return None;
                }
                if old_row[12..24] != row[12..24] {
                    if !scalar_graph_fixed {
                        return None;
                    }
                    // Scalar retargets prove fixed field coordinates. A pure
                    // kind change can instead use an already proved Resize
                    // transplant, whose field moves with its instruction.
                    if old_row[..8] != row[..8] {
                        return None;
                    }
                    // Full CET reference accounting follows the named symbol,
                    // independent of a scalar field's addend. Its numeric delta
                    // is proved separately by scalar::prepare. Threaded code
                    // still needs a canonical branch destination.
                    if threading
                        && executable
                        && matches!(
                            u32::from_le_bytes(row[8..12].try_into().ok()?),
                            bald_elf_types::R_X86_64_PC32 | bald_elf_types::R_X86_64_PLT32
                        )
                        && (i64::from_le_bytes(old_row[16..24].try_into().ok()?) != -4
                            || i64::from_le_bytes(row[16..24].try_into().ok()?) != -4)
                    {
                        return None;
                    }
                    let prior = ri.ok().map(|at| member.references[at].clone());
                    let repaired = bald_elf_incr_endbr_scalar::prepare(
                        member,
                        &old_blob,
                        bald_elf_incr_endbr_scalar::Context {
                            loader: if view.section(change.section as usize)?.flags() & bald_elf_types::SHF_ALLOC != 0
                                && image_headers.as_ref()?.0.file_type == bald_elf_types::ET_DYN
                                && u32::from_le_bytes(row[8..12].try_into().ok()?) == bald_elf_types::R_X86_64_64
                            {
                                *loader
                            } else {
                                None
                            },
                            surviving: *survivors
                                .entry(change.section)
                                .or_insert_with(|| bald_elf_incr_endbr_scalar::coverage::survivors(table))
                                .as_ref()?
                                .get(change.ordinal as usize)?,
                            allocated: view.section(change.section as usize)?.flags() & bald_elf_types::SHF_ALLOC != 0,
                            file,
                            image,
                            tree,
                            headers: image_headers.as_ref()?,
                        },
                        prior.as_ref(),
                        (change.section, change.ordinal, executable),
                        (old_row, row),
                    )?;
                    if threading
                        && executable
                        && matches!(
                            u32::from_le_bytes(row[8..12].try_into().ok()?),
                            bald_elf_types::R_X86_64_PC32 | bald_elf_types::R_X86_64_PLT32
                        )
                    {
                        // A different jump destination can affect unchanged
                        // threaded callers. Its reverse graph is a separate proof.
                        if repaired.writes.changed() {
                            return None;
                        }
                        bald_elf_incr_endbr_scalar::threaded(prior.as_ref()?, old_row, tree)?;
                        bald_elf_incr_endbr_scalar::threaded(&repaired.reference, row, tree)?;
                    }
                    if let Some(prior) = &prior
                        && !prior.direct
                    {
                        for &target in prior.targets.iter() {
                            *deltas.entry(target).or_default() -= 1;
                        }
                    }
                    if !repaired.reference.direct {
                        for &target in repaired.reference.targets.iter() {
                            *deltas.entry(target).or_default() += 1;
                        }
                    }
                    match ri {
                        Ok(at) => member.references[at] = repaired.reference,
                        Err(_) if !repaired.reference.targets.is_empty() => insertions.push(repaired.reference),
                        Err(_) => {}
                    }
                    if repaired.writes.changed() {
                        repaired.writes.append(scalar_writes.entry(fi).or_default());
                    }
                    consumed += 1;
                    continue;
                }
                let ri = ri.ok()?;
                let reference = &mut member.references[ri];
                if !reference.plain {
                    return None;
                }
                if (view.section(change.section as usize)?.flags() & bald_elf_types::SHF_EXECINSTR != 0)
                    != reference.executable
                {
                    return None;
                }
                let rtype = u32::from_le_bytes(row[8..12].try_into().ok()?);
                // A canonical reference reaches the actual raw landing pad,
                // which cannot be a jump-chain entry. Interior addends and
                // ambiguous section-relative targets need a different proof.
                if threading && reference.executable {
                    if reference.targets.len() != 1 || i64::from_le_bytes(row[16..24].try_into().ok()?) != -4 {
                        return None;
                    }
                    let target = *reference.targets.iter().next()?;
                    if !Record::decode(&tree.get(bald_elf_incr_cet_state::key(target))??)?.current.raw {
                        return None;
                    }
                }
                let direct = match rtype {
                    bald_elf_types::R_X86_64_PC32 => false,
                    bald_elf_types::R_X86_64_PLT32 => reference.executable,
                    _ => return None,
                };
                if direct != reference.direct {
                    let delta = if direct { -1 } else { 1 };
                    for &target in reference.targets.iter() {
                        *deltas.entry(target).or_default() += delta;
                    }
                }
                reference.direct = direct;
                consumed += 1;
            }
            // Cold records omit references with no eligible head targets.
            member.references.retain(|reference| !reference.targets.is_empty());
            bald_elf_incr_endbr_codec::references::merge(&mut member.references, insertions)?;
        }
        if consumed != file.route_changes.len() {
            return None;
        }
        result.members.insert(fi, members);
    }
    let touched = |offset: u64| {
        plan.output.files.iter().flat_map(|file| &file.secs).any(|section| {
            let Some(start) = section.out_off else {
                return false;
            };
            let length = match section.mode {
                PatchMode::Window { zero_to, .. } | PatchMode::Gaps { zero_to, .. } => section.size.max(zero_to),
                PatchMode::Resize { slot, .. } => slot,
                PatchMode::FieldWrites { .. } => return false,
            };
            start < offset.saturating_add(4) && start.checked_add(length).is_some_and(|end| offset < end)
        })
    };
    let mut repairs = Vec::new();
    for (offset, delta) in deltas {
        if delta == 0 {
            continue;
        }
        let old = Record::decode(&tree.get(bald_elf_incr_cet_state::key(offset))??)?.current;
        let mut current = old;
        current.count = u64::try_from(i128::from(old.count).checked_add(delta)?).ok()?;
        let at = usize::try_from(offset).ok()?;
        if stale(image, at, old, pad, nop)? {
            return None;
        }
        if old.rewritten() != current.rewritten() && !touched(offset) {
            repairs.push(FieldWrite {
                target: bald_input_cache_patch::FieldTarget::Section,
                output_offset: offset,
                value: u64::from(u32::from_le_bytes(landing_bytes(current, pad, nop))),
                width: 4,
            });
        }
        overrides.set(tree, offset, current)?;
        result.old.insert(offset, old);
    }
    plan.output.repairs.extend(repairs);
    for (fi, writes) in scalar_writes {
        plan.output.files[fi].secs.push(bald_input_cache_patch::PatchSec {
            out_off: None,
            size: 0,
            src_off: 0,
            mode: PatchMode::FieldWrites { writes },
            sechash_field_off: None,
            new_sechash: 0,
            winhash_field_off: None,
            new_winhash: 0,
        });
    }
    for file in &mut plan.output.files {
        file.route_changes.clear();
    }
    Some(result)
}

fn hidden_call_changed(member: &Member, old: &[u8], new: &[u8]) -> Option<bool> {
    let kind = |row: &[u8]| Some(u32::from_le_bytes(row.get(8..12)?.try_into().ok()?));
    let index = |row: &[u8]| Some(u32::from_le_bytes(row.get(12..16)?.try_into().ok()?));
    let (old_index, new_index) = (index(old)?, index(new)?);
    let (old_call, new_call) =
        (kind(old)? == bald_elf_types::R_X86_64_PLT32, kind(new)? == bald_elf_types::R_X86_64_PLT32);
    if (!old_call && !new_call) || old_call == new_call && old_index == new_index {
        return Some(false);
    }
    let hidden = |index| {
        let at = member.bindings.binary_search_by_key(&index, |binding| binding.index).ok()?;
        Some(member.bindings[at].gnu_hidden)
    };
    Some(old_call && hidden(old_index)? || new_call && hidden(new_index)?)
}

fn pie_image(image: &[u8]) -> Option<bool> {
    if u16::from_le_bytes(image.get(16..18)?.try_into().ok()?) != bald_elf_types::ET_DYN {
        return Some(false);
    }
    let view = bald_elf64_view::Elf64View::parse(image).ok()?;
    for section in view.sections().filter(|section| section.section_type() == bald_elf_types::SHT_DYNAMIC) {
        let bytes = image.get(section.file_range(image.len())?)?;
        if !bytes.len().is_multiple_of(16) {
            return None;
        }
        for row in bytes.as_chunks::<16>().0 {
            if i64::from_le_bytes(row[..8].try_into().ok()?) == bald_elf_types::DT_FLAGS_1
                && u64::from_le_bytes(row[8..].try_into().ok()?) & bald_elf_types::DF_1_PIE != 0
            {
                return Some(true);
            }
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::hidden_call_changed;
    use bald_elf_incr_endbr_codec::{Binding, Member};
    use bald_elf_types::{R_X86_64_PC32, R_X86_64_PLT32};
    #[test]
    fn selected_hidden_calls_require_binding_reclassification_only_on_demand_changes() {
        let member = Member {
            bindings: vec![
                Binding { index: 3, address: 0x1000, gnu_hidden: true },
                Binding { index: 4, address: 0x2000, gnu_hidden: false },
            ],
            name: String::new(),
            heads: Vec::new(),
            references: Vec::new(),
            owner: None,
        };
        let row = |kind: u32, index: u32, addend: i64| {
            let mut bytes = [0; 24];
            bytes[8..12].copy_from_slice(&kind.to_le_bytes());
            bytes[12..16].copy_from_slice(&index.to_le_bytes());
            bytes[16..].copy_from_slice(&addend.to_le_bytes());
            bytes
        };
        for (old, new, expected) in [
            (row(R_X86_64_PC32, 3, -4), row(R_X86_64_PLT32, 3, -4), Some(true)),
            (row(R_X86_64_PLT32, 3, -4), row(R_X86_64_PC32, 3, -4), Some(true)),
            (row(R_X86_64_PLT32, 3, -4), row(R_X86_64_PLT32, 3, 0), Some(false)),
            (row(R_X86_64_PC32, 4, -4), row(R_X86_64_PLT32, 4, -4), Some(false)),
            (row(R_X86_64_PLT32, 3, -4), row(R_X86_64_PLT32, 4, -4), Some(true)),
            (row(R_X86_64_PC32, 9, -4), row(R_X86_64_PLT32, 9, -4), None),
        ] {
            assert_eq!(hidden_call_changed(&member, &old, &new), expected);
        }
    }
}

/// The bytes a landing pad in state `target` holds: the pad, or the NOP a
/// rewrite left.
pub(crate) fn landing_bytes(target: Target, pad: [u8; 4], nop: [u8; 4]) -> [u8; 4] {
    if target.rewritten() { nop } else { pad }
}

/// Whether the image no longer holds what a raw landing pad's recorded
/// state `old` says is at `at`; `None` past the image's end.
pub(crate) fn stale(image: &[u8], at: usize, old: Target, pad: [u8; 4], nop: [u8; 4]) -> Option<bool> {
    Some(old.raw && image.get(at..at.checked_add(4)?)? != landing_bytes(old, pad, nop))
}
