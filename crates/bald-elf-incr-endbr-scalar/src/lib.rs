//! A scalar relocation consumes selected addresses, never input visibility.
pub mod coverage;
#[cfg(test)]
mod tests;
pub mod writes;
use bald_elf_incr_cet_state::key;
use bald_elf_incr_endbr_codec::{Member, Reference, Targets};
use bald_input_cache_fingerprint::PatchBlobView;
use bald_input_cache_patch::{FieldTarget, FieldWrite, PatchFile, PatchMode};
use bald_input_types::SectionId;
use bald_relink_state_map::Tree;
use writes::Writes;

fn word(row: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        row.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}
fn nonallocated(sections: &[bald_elf_abi::Shdr], offset: u64, width: u64) -> bool {
    let Some(end) = offset.checked_add(width) else {
        return false;
    };
    let mut covered = false;
    for section in sections {
        if section.sh_type == bald_elf_types::SHT_NOBITS {
            continue;
        }
        let Some(section_end) = section.sh_offset.checked_add(section.sh_size) else {
            return false;
        };
        if section.sh_flags & bald_elf_types::SHF_ALLOC != 0 {
            if offset < section_end && section.sh_offset < end {
                return false;
            }
        } else {
            covered |= offset >= section.sh_offset && end <= section_end;
        }
    }
    covered
}
fn binding(member: &Member, index: u32) -> Option<u64> {
    let at = member
        .bindings
        .binary_search_by_key(&index, |row| row.index)
        .ok()?;
    Some(member.bindings[at].address)
}
fn target(sections: &[bald_elf_abi::Shdr], address: u64, tree: &Tree<'_>) -> Option<Targets> {
    for section in sections {
        if section.sh_flags & bald_elf_types::SHF_EXECINSTR == 0
            || section.sh_type == bald_elf_types::SHT_NOBITS
        {
            continue;
        }
        if address < section.sh_addr || address >= section.sh_addr.checked_add(section.sh_size)? {
            continue;
        }
        let offset = section.sh_offset.checked_add(address - section.sh_addr)?;
        return Targets::from_slice(if tree.get(key(offset))?.is_some() {
            std::slice::from_ref(&offset)
        } else {
            &[]
        });
    }
    Targets::from_slice(&[])
}
fn overlaps(tree: &Tree<'_>, offset: u64, end: u64) -> Option<bool> {
    Some(
        !tree
            .range(key(offset.saturating_sub(3)), key(end))?
            .is_empty(),
    )
}

pub struct Repair {
    pub reference: Reference,
    pub writes: Writes,
}
pub struct Context<'a, 'tree> {
    pub surviving: u8,
    pub loader: Option<bald_elf_incr_loader::View<'a>>,
    pub allocated: bool,
    pub file: &'a PatchFile,
    pub image: &'a [u8],
    pub tree: &'a Tree<'tree>,
    pub headers: &'a (bald_elf_image_headers::Header, Vec<bald_elf_abi::Shdr>),
}
pub fn prepare(
    member: &Member,
    blob: &PatchBlobView<'_>,
    context: Context<'_, '_>,
    reference: Option<&Reference>,
    coordinate: (u32, u32, bool),
    rows: (&[u8], &[u8]),
) -> Option<Repair> {
    let Context {
        surviving,
        loader,
        allocated,
        file,
        image,
        tree,
        headers,
    } = context;
    let (section, ordinal, executable) = coordinate;
    let (old, new) = rows;
    if old.len() != 24 || new.len() != 24 || old[..8] != new[..8] {
        return None;
    }
    let kind = u32::from_le_bytes(new[8..12].try_into().ok()?);
    let old_kind = u32::from_le_bytes(old[8..12].try_into().ok()?);
    let width = match (old_kind, kind) {
        (old, new) if old == new => match new {
            bald_elf_types::R_X86_64_64 | bald_elf_types::R_X86_64_PC64 => 8usize,
            bald_elf_types::R_X86_64_32
            | bald_elf_types::R_X86_64_32S
            | bald_elf_types::R_X86_64_PC32
            | bald_elf_types::R_X86_64_PLT32 => 4,
            _ => return None,
        },
        (
            bald_elf_types::R_X86_64_PC32 | bald_elf_types::R_X86_64_PLT32,
            bald_elf_types::R_X86_64_PC32 | bald_elf_types::R_X86_64_PLT32,
        ) => 4,
        _ => return None,
    };
    // Position-independent absolute pointers can have a separate dynamic
    // relocation addend. Do not change only the image field in that case.
    let dynamic_absolute = matches!(
        kind,
        bald_elf_types::R_X86_64_64 | bald_elf_types::R_X86_64_32 | bald_elf_types::R_X86_64_32S
    ) && headers.0.file_type != bald_elf_types::ET_EXEC;
    if dynamic_absolute
        && (headers.0.file_type != bald_elf_types::ET_DYN
            || allocated && kind != bald_elf_types::R_X86_64_64)
    {
        return None;
    }
    let index = |row: &[u8]| Some(u32::from_le_bytes(row.get(12..16)?.try_into().ok()?));
    let old_address = binding(member, index(old)?)?;
    let address = binding(member, index(new)?)?;
    let old_targets = if allocated {
        target(&headers.1, old_address, tree)?
    } else {
        Targets::from_slice(&[])?
    };
    let targets = if allocated {
        target(&headers.1, address, tree)?
    } else {
        Targets::from_slice(&[])?
    };
    match reference {
        Some(prior)
            if !prior.plain || prior.executable != executable || prior.targets != old_targets =>
        {
            return None;
        }
        None if !old_targets.is_empty() => return None,
        _ => {}
    }
    let addend = |row: &[u8]| Some(i64::from_le_bytes(row.get(16..24)?.try_into().ok()?));
    let delta = i128::from(address)
        .checked_sub(i128::from(old_address))?
        .checked_add(i128::from(addend(new)?))?
        .checked_sub(i128::from(addend(old)?))?;
    let (output, size) = *blob.jobs.get(&SectionId::from_u32(section))?;
    let relative = word(old, 0)?;
    if relative.checked_add(width as u64)? > size {
        return None;
    }
    let offset = output.checked_add(relative)?;
    let end = offset.checked_add(width as u64)?;
    // A nonallocated source can be placed into an allocated output section by
    // a script. Prove the complete physical field outside all allocated output
    // ranges before allowing an absolute repair without loader metadata.
    if dynamic_absolute && !allocated && !nonallocated(&headers.1, offset, width as u64) {
        return None;
    }
    // Numeric repairs initially qualify unchanged contribution bodies. A body
    // rewrite needs a separate post-copy provenance proof, never overlapping
    // generic writes or landing-pad preimages silently.
    if file.secs.iter().any(|section| {
        section.out_off.is_some_and(|start| {
            let len = match section.mode {
                PatchMode::Resize { slot, .. } => slot,
                PatchMode::FieldWrites { .. } => 0,
                PatchMode::Window { .. } | PatchMode::Gaps { .. } => section.size,
            };
            start < end && start.checked_add(len).is_none_or(|end| offset < end)
        })
    }) {
        return None;
    }
    // A four-byte landing pad overlaps this field exactly when its start
    // lies in [offset - 3, end). Seek that same authenticated interval once
    // instead of repeating a point proof for each byte of every scalar.
    // The upper bound also keeps unrelated later payloads unopened.
    if overlaps(tree, offset, end)? {
        return None;
    }
    let at = usize::try_from(offset).ok()?;
    let field = image.get(at..at.checked_add(width)?)?;
    if dynamic_absolute && allocated {
        let expected = old_address.wrapping_add_signed(addend(old)?).to_le_bytes();
        if field
            .iter()
            .enumerate()
            .any(|(index, byte)| surviving & (1 << index) != 0 && *byte != expected[index])
        {
            return None;
        }
    }
    let full_mask = ((1u16 << width) - 1) as u8;
    if surviving & !full_mask != 0 {
        return None;
    }
    let writes = if surviving == 0 {
        Writes::Empty
    } else if surviving != full_mask {
        let place = headers.1.iter().find_map(|s| {
            (s.sh_type != bald_elf_types::SHT_NOBITS
                && offset >= s.sh_offset
                && offset - s.sh_offset < s.sh_size)
                .then(|| s.sh_addr.checked_add(offset - s.sh_offset))
                .flatten()
        })?;
        let value = |base: u64, addend: i64| -> Option<u64> {
            let value = base.wrapping_add(addend as u64);
            match kind {
                bald_elf_types::R_X86_64_64 => Some(value),
                bald_elf_types::R_X86_64_PC64 => Some(value.wrapping_sub(place)),
                bald_elf_types::R_X86_64_32 => Some(u64::from(u32::try_from(value).ok()?)),
                bald_elf_types::R_X86_64_32S => {
                    Some(u64::from(i32::try_from(value as i64).ok()? as u32))
                }
                _ => Some(u64::from(
                    i32::try_from(value.wrapping_sub(place) as i64).ok()? as u32,
                )),
            }
        };
        Writes::fragments(
            offset,
            surviving,
            field,
            value(old_address, addend(old)?)?.to_le_bytes(),
            value(address, addend(new)?)?.to_le_bytes(),
        )?
    } else {
        let (value, changed) = if width == 4 {
            let stored = u32::from_le_bytes(field.try_into().ok()?);
            let value = if kind == bald_elf_types::R_X86_64_32 {
                u32::try_from(u64::from(stored).wrapping_add(delta as u64)).ok()?
            } else if kind == bald_elf_types::R_X86_64_32S {
                i32::try_from((stored as i32 as i64 as u64).wrapping_add(delta as u64) as i64)
                    .ok()? as u32
            } else {
                i32::try_from(i128::from(stored as i32).checked_add(delta)?).ok()? as u32
            };
            (u64::from(value), value != stored)
        } else {
            let stored = u64::from_le_bytes(field.try_into().ok()?);
            // ELF absolute 64-bit arithmetic is modulo 2^64, including signed
            // addends. The unchanged field authenticates the old selected S+A.
            let value = stored.wrapping_add(delta as u64);
            (value, value != stored)
        };
        if changed {
            Writes::One(FieldWrite {
                output_offset: offset,
                value,
                width: width as u8,
                target: FieldTarget::Section,
            })
        } else {
            Writes::Empty
        }
    };

    let writes = if dynamic_absolute && allocated {
        let place = headers.1.iter().find_map(|section| {
            (section.sh_flags & bald_elf_types::SHF_ALLOC != 0
                && section.sh_type != bald_elf_types::SHT_NOBITS
                && offset >= section.sh_offset
                && end <= section.sh_offset.checked_add(section.sh_size)?)
            .then(|| section.sh_addr.checked_add(offset - section.sh_offset))
            .flatten()
        })?;
        let site = loader?.get(section, ordinal)?;
        let metadata = bald_elf_incr_loader::repair(
            site,
            image,
            place,
            old_address.wrapping_add_signed(addend(old)?),
            address.wrapping_add_signed(addend(new)?),
        )?;
        writes.with_metadata(metadata)
    } else {
        writes
    };
    Some(Repair {
        reference: Reference {
            section,
            ordinal,
            targets,
            direct: executable && kind == bald_elf_types::R_X86_64_PLT32,
            plain: true,
            executable,
        },
        writes,
    })
}

pub fn threaded(reference: &Reference, row: &[u8], tree: &Tree<'_>) -> Option<()> {
    if reference.targets.len() != 1 || i64::from_le_bytes(row.get(16..24)?.try_into().ok()?) != -4 {
        return None;
    }
    let offset = *reference.targets.iter().next()?;
    bald_elf_incr_cet_state::Record::decode(&tree.get(key(offset))??)?
        .current
        .raw
        .then_some(())
}
