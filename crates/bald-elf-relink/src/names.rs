//! Repair object-qualified synthesized FILE names on positional input renames.
use bald_fast_relink_plan::{FastPatchPlan, FastRelinkMiss, FastVerdict};
use bald_input_cache_patch::{BuildIdDescriptor, FieldWrite, PatchPlan};
use bald_input_cache_state::CacheRead;
use bald_input_types::SymbolId;

#[inline]
pub fn prepare(cache: CacheRead<'_>, verdict: &mut FastVerdict) {
    let renamed = match &*verdict {
        FastVerdict::Null(plan) => plan.rename.is_some(),
        FastVerdict::Patch(plan) => plan.cache.rename.is_some(),
        FastVerdict::Full(_) => false,
    };
    if renamed {
        prepare_renamed(cache, verdict);
    }
}
#[inline(never)]
fn prepare_renamed(cache: CacheRead<'_>, verdict: &mut FastVerdict) {
    let rename = match &*verdict {
        FastVerdict::Null(plan) => plan.rename.as_ref(),
        FastVerdict::Patch(plan) => plan.cache.rename.as_ref(),
        FastVerdict::Full(_) => return,
    };
    let Some(rename) = rename else { return };
    let Some(repairs) = repairs(cache, &rename.renamed) else {
        *verdict = FastVerdict::Full(FastRelinkMiss::InputProofFailed);
        return;
    };
    if repairs.is_empty() {
        return;
    }
    match verdict {
        FastVerdict::Patch(plan) => plan.output.repairs.extend(repairs),
        FastVerdict::Null(_) => {
            let FastVerdict::Null(plan) =
                std::mem::replace(verdict, FastVerdict::Full(FastRelinkMiss::CacheUnavailable))
            else {
                unreachable!()
            };
            let Some(loaded) = cache.loaded() else { return };
            *verdict = FastVerdict::Patch(FastPatchPlan {
                output: PatchPlan {
                    lld: false,
                    repairs,
                    originals: Vec::new(),
                    code_rewrites: Vec::new(),
                    files: Vec::new(),
                    build_id: (loaded.bid_kind == 1).then_some(BuildIdDescriptor {
                        output_offset: loaded.bid_off,
                        len: loaded.bid_len,
                    }),
                },
                cache: plan,
            });
        }
        FastVerdict::Full(_) => unreachable!(),
    }
}
fn basename(path: &str) -> &[u8] {
    path.rsplit(['/', '\\']).next().unwrap_or(path).as_bytes()
}
fn repairs(cache: CacheRead<'_>, renamed: &[(String, String)]) -> Option<Vec<FieldWrite>> {
    use std::io::Read as _;
    let loaded = cache.loaded()?;
    let mut image = None;
    let mut repairs = Vec::new();
    for (old, new) in renamed {
        let (before, after) = (basename(old), basename(new));
        if before == after {
            continue;
        }
        let mut magic = [0; 8];
        let path = bald_chroot::resolve(cache.chroot(), std::path::Path::new(new));
        std::fs::File::open(&path)
            .ok()?
            .read_exact(&mut magic)
            .ok()?;
        // A regular archive's FILE names come from its members, not its path.
        if &magic == b"!<arch>\n" {
            continue;
        }
        let blob = bald_input_cache_fingerprint::decode_patch_blob(
            loaded.index.get(old.as_bytes())?.patch,
        )?;
        let Some(slot) = blob.sym_slots.get(&SymbolId::from_u32(0)) else {
            // An object naming its own FILE (rustc's codegen units do) keeps
            // that name. Without --incremental, a cache from before every
            // link recorded the synthesized FILE's slot cannot place it.
            if blob.incremental || names_own_file(&path)? {
                continue;
            }
            return None;
        };
        if image.is_none() {
            let file = std::fs::File::open(cache.output_path()?).ok()?;
            // SAFETY: the fast-relink proof authenticated this read-only output.
            image = Some(unsafe { memmap2::Mmap::map(&file) }.ok()?);
        }
        let image = image.as_ref()?;
        let (header, sections) = bald_elf_image_headers::section_table(image).ok()?;
        let wide = header.ident[4] == bald_elf_types::ELFCLASS64;
        let little = header.ident[5] == bald_elf_types::ELFDATA2LSB;
        let symtab = sections
            .iter()
            .find(|s| s.sh_type == bald_elf_types::SHT_SYMTAB)?;
        if symtab.sh_offset != blob.out_symtab_off {
            return None;
        }
        let width = if wide { 24 } else { 16 };
        let start = usize::try_from(symtab.sh_offset)
            .ok()?
            .checked_add(slot.index().checked_mul(width)?)?;
        let row = image.get(start..start.checked_add(width)?)?;
        if row[if wide { 4 } else { 12 }] != bald_elf_types::STT_FILE {
            return None;
        }
        let bytes: [u8; 4] = row[..4].try_into().ok()?;
        let name = if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        };
        let strings = sections.get(symtab.sh_link as usize)?;
        if strings.sh_type != bald_elf_types::SHT_STRTAB {
            return None;
        }
        let relative = usize::try_from(name).ok()?;
        // Full emission appends strings in symbol order. The next nonzero
        // name offset seals this FILE entry's allocation, including unused
        // suffix bytes after a previous shortening. Only the adjacent string
        // boundary is read; no input provider is scanned.
        let table_at = usize::try_from(symtab.sh_offset).ok()?;
        let table_len = usize::try_from(symtab.sh_size).ok()?;
        let table = image.get(table_at..table_at.checked_add(table_len)?)?;
        if !table.len().is_multiple_of(width) || slot.index() >= table.len() / width {
            return None;
        }
        let strings_len = usize::try_from(strings.sh_size).ok()?;
        let limit = table
            .chunks_exact(width)
            .skip(slot.index().checked_add(1)?)
            .map(|row| {
                let word: [u8; 4] = row[..4].try_into().expect("symbol width is at least 16");
                if little {
                    u32::from_le_bytes(word)
                } else {
                    u32::from_be_bytes(word)
                }
            })
            .find(|offset| *offset != 0)
            .map_or(Some(strings_len), |offset| usize::try_from(offset).ok())?;
        if limit > strings_len
            || limit <= relative
            || before.len().checked_add(1)? > limit - relative
            || after.len().checked_add(1)? > limit - relative
        {
            return None;
        }
        let end = relative.checked_add(before.len())?;
        if end.checked_add(1)? > usize::try_from(strings.sh_size).ok()? {
            return None;
        }
        let start = usize::try_from(strings.sh_offset)
            .ok()?
            .checked_add(relative)?;
        if image.get(start..start.checked_add(before.len())?)? != before
            || image.get(start.checked_add(before.len())?) != Some(&0)
        {
            return None;
        }
        repairs.extend(
            after
                .iter()
                .copied()
                .chain(std::iter::once(0))
                .enumerate()
                .map(|(i, byte)| FieldWrite {
                    target: bald_input_cache_patch::FieldTarget::SymbolName,
                    output_offset: (start + i) as u64,
                    value: u64::from(byte),
                    width: 1,
                }),
        );
    }
    Some(repairs)
}

/// Whether an object names its own FILE local, which the output keeps in
/// place of a name synthesized from the object's path.
fn names_own_file(path: &std::path::Path) -> Option<bool> {
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: a read-only view of an input the relink proof already read.
    let data = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let (header, sections) = bald_elf_image_headers::section_table(&data).ok()?;
    let wide = header.ident[4] == bald_elf_types::ELFCLASS64;
    let symtab = sections
        .iter()
        .find(|s| s.sh_type == bald_elf_types::SHT_SYMTAB)?;
    let (width, info) = if wide { (24, 4) } else { (16, 12) };
    let start = usize::try_from(symtab.sh_offset).ok()?;
    let locals = usize::try_from(symtab.sh_info).ok()?;
    let table = data.get(start..start.checked_add(locals.checked_mul(width)?)?)?;
    Some(
        table
            .chunks_exact(width)
            .any(|row| row[info] & 0xf == bald_elf_types::STT_FILE),
    )
}
