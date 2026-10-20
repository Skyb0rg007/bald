//! Plan changed contribution repairs from a bounded preview of native writes.
use crate::codec::{
    Rewrite, Section, decode_section, decode_stub, encode_section, stub_key, stub_value,
};
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::{FieldWrite, PatchMode};
use bald_input_cache_state::CacheRead;
use bald_output_patch::preview::Preview;
use bald_relink_reuse::Session;
use bald_relink_state_map::Tree;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Options {
    pub page: bool,
    pub multiply: bool,
    pub adr: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    State,
    Proof,
    Capacity,
}
struct Work {
    section: Section,
    len: u64,
    room: u64,
    mapping: Vec<(u64, bool)>,
}
pub struct Pending {
    bytes: u64,
    changed: bool,
}
impl Pending {
    pub fn checked_bytes(&self) -> u64 {
        self.bytes
    }
    pub fn changed(&self) -> bool {
        self.changed
    }
}
fn range(section: &bald_input_cache_patch::PatchSec) -> Option<(u64, u64, u64)> {
    let base = section.out_off?;
    let (size, capacity) = match section.mode {
        PatchMode::Window { zero_to, .. } | PatchMode::Gaps { zero_to, .. } => {
            (section.size, section.size.max(zero_to))
        }
        PatchMode::Resize { new_size, slot, .. } => (new_size, slot),
        PatchMode::FieldWrites { .. } => return None,
    };
    Some((base, base.checked_add(size)?, base.checked_add(capacity)?))
}
fn intersects(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}
fn write(offset: u64, value: u32) -> FieldWrite {
    FieldWrite {
        target: bald_input_cache_patch::FieldTarget::Section,
        output_offset: offset,
        value: u64::from(value),
        width: 4,
    }
}
fn read(preview: &Preview<'_>, repairs: &[FieldWrite], at: u64, len: usize) -> Option<Vec<u8>> {
    let start = usize::try_from(at).ok()?;
    let mut bytes = preview.read(start..start.checked_add(len)?)?;
    for repair in repairs {
        for (i, byte) in repair.value.to_le_bytes()[..usize::from(repair.width)]
            .iter()
            .enumerate()
        {
            let offset = repair.output_offset.checked_add(i as u64)?;
            if let Some(index) = offset.checked_sub(at).filter(|&offset| offset < len as u64) {
                bytes[index as usize] = *byte;
            }
        }
    }
    Some(bytes)
}
fn sites(section: &Section, rows: &[(u64, bool)], bytes: &[u8], options: Options) -> Vec<usize> {
    let mut mapping = Vec::new();
    for &(at, code) in rows {
        if mapping.last().is_none_or(|&(_, last)| last != code) {
            mapping.push((at.min(bytes.len() as u64) as usize, code));
        }
    }
    let first = usize::from(mapping.first().is_some_and(|&(_, code)| !code));
    let mut sites = Vec::new();
    for run in mapping[first..].chunks(2) {
        let (start, end) = (run[0].0, run.get(1).map_or(bytes.len(), |&(at, _)| at));
        if options.page {
            bald_aarch64_errata::scan_843419(bytes, section.address, start, end, |_, moved| {
                sites.push(moved)
            });
        }
        if options.multiply {
            bald_aarch64_errata::scan_835769(bytes, start, end, |moved| sites.push(moved));
        }
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}
fn branch(from: u64, to: u64) -> Option<u32> {
    let distance = i128::from(to) - i128::from(from);
    if distance % 4 != 0 || !(-(1i128 << 27)..1i128 << 27).contains(&distance) {
        return None;
    }
    Some(0x1400_0000 | (((distance / 4) as u32) & 0x03ff_ffff))
}
pub fn prepare(
    cache: CacheRead<'_>,
    plan: &mut FastPatchPlan,
    options: Options,
    session: Arc<Session>,
) -> Result<Pending, Miss> {
    let mut miss = Miss::State;
    let result = (|| {
        let loaded = cache.loaded()?;
        let mut tree = Tree::new(&session, loaded.code_root)?;
        let file = bald_input_cache_io::open_regular(cache.output_path()?, false).ok()?;
        // SAFETY: the native proof established the output generation; this view is read-only.
        let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        if !matches!(image.get(18..20)?, [183, 0] | [0, 183]) {
            return None;
        }
        let mut works = Vec::new();
        for file in &plan.output.files {
            if file.secs.is_empty() {
                continue;
            }
            let old = plan
                .cache
                .rename
                .as_ref()
                .and_then(|rename| {
                    rename
                        .renamed
                        .iter()
                        .find(|(_, new)| new == &file.path)
                        .map(|(old, _)| old.as_str())
                })
                .unwrap_or(&file.path);
            let placement = bald_elf_incr_geometry::current(cache, old, file)?;
            let objects = if file.data.starts_with(b"!<arch>\n") {
                bald_elf_incr_geometry::members(
                    file.data.get(..usize::try_from(file.input_size).ok()?)?,
                )?
            } else {
                [("", file.data.as_slice())].into_iter().collect()
            };
            let mut mappings = std::collections::BTreeMap::new();
            for patch in &file.secs {
                let Some((base, end, slot_end)) = range(patch) else {
                    continue;
                };
                let mut found = None;
                for (member, jobs) in &placement.members {
                    for (&input, &(offset, size)) in jobs {
                        if offset == base
                            && crate::view::executable(
                                objects.get(member.as_str())?,
                                input.index() as u32,
                            )?
                        {
                            if found.is_some() {
                                return None;
                            }
                            found = Some((member, input, size));
                        }
                    }
                }
                let Some((member, input, size)) = found else {
                    continue;
                };
                if !mappings.contains_key(member) {
                    mappings.insert(
                        member,
                        crate::view::mappings(objects.get(member.as_str())?)?,
                    );
                }
                let address = crate::view::address(&image, base)?;
                let room = slot_end.checked_sub(base)?;
                let section = match tree.get(u128::from(base))? {
                    Some(row) => {
                        let section = decode_section(&row)?;
                        if section.input != (input.index() as u32)
                            || section.offset != base
                            || section.address != address
                        {
                            return None;
                        }
                        section
                    }
                    None => Section {
                        input: (input.index() as u32),
                        offset: base,
                        address,
                        len: size,
                        capacity: room,
                        rewrites: Vec::new(),
                    },
                };
                let len = end.checked_sub(base)?;
                let room = room.min(section.capacity);
                if len > room {
                    miss = Miss::Capacity;
                    return None;
                }
                works.push(Work {
                    section,
                    len,
                    room,
                    mapping: mappings
                        .get(member)?
                        .get(&(input.index() as u32))
                        .cloned()
                        .unwrap_or_default(),
                });
            }
        }
        miss = Miss::Proof;
        for work in &works {
            tree.set(u128::from(work.section.offset), None)?;
            for rewrite in &work.section.rewrites {
                if let Some(stub) = rewrite.stub {
                    verify_stub(&image, &work.section, rewrite)?;
                    if decode_stub(&tree.get(stub_key(stub))??)?
                        != (work.section.offset, rewrite.offset)
                    {
                        return None;
                    }
                    tree.set(stub_key(stub), None)?;
                }
                if crate::record::word(&image, rewrite.offset)? != rewrite.applied {
                    return None;
                }
                plan.output
                    .originals
                    .push(write(rewrite.offset, rewrite.original));
            }
        }
        let mut live = Vec::new();
        for patch in plan.output.files.iter().flat_map(|file| &file.secs) {
            let Some((start, _, end)) = range(patch) else {
                continue;
            };
            for (key, row) in tree.range(stub_key(start.saturating_sub(7)), stub_key(end))? {
                live.push((key as u64, decode_stub(&row)?));
            }
        }
        live.sort_unstable();
        live.dedup();
        let mut repairs = Vec::new();
        let preview = Preview::new(&image, &plan.output).ok()?;
        // A slot refill may clear a neighbour's still-live full-link stub. Preserve
        // it; an actual body cannot grow through the occupied stub's capacity.
        for &(stub, (owner, site)) in &live {
            let stub_end = stub.checked_add(8)?;
            for patch in plan.output.files.iter().flat_map(|file| &file.secs) {
                let Some((base, body_end, slot_end)) = range(patch) else {
                    continue;
                };
                // A full link would move stubs after a body that changed size.
                if intersects((base, slot_end), (stub, stub_end))
                    && works
                        .iter()
                        .any(|w| w.section.offset == base && w.len != w.section.len)
                {
                    return None;
                }
                if intersects((base, body_end), (stub, stub_end)) {
                    let row = tree.get(u128::from(owner))??;
                    let mut provider = decode_section(&row)?;
                    let index = provider
                        .rewrites
                        .iter()
                        .position(|r| r.offset == site && r.stub == Some(stub))?;
                    let old = &provider.rewrites[index];
                    verify_stub(&image, &provider, old)?;
                    let slots = std::iter::once((
                        provider.offset,
                        provider.address,
                        provider.len,
                        provider.capacity,
                    ))
                    .chain(
                        works
                            .iter()
                            .map(|w| (w.section.offset, w.section.address, w.len, w.room)),
                    );
                    let mut found = None;
                    for (offset, address, len, capacity) in slots {
                        let mut next = offset.checked_add(len)?.checked_add(3)? & !3;
                        let limit = offset.checked_add(capacity)?;
                        while next.checked_add(8)? <= limit {
                            if let Some((_, body_end)) = works
                                .iter()
                                .filter_map(|w| {
                                    let start = w.section.offset;
                                    let end = start.checked_add(w.len)?;
                                    intersects((next, next + 8), (start, end))
                                        .then_some((start, end))
                                })
                                .next()
                            {
                                next = body_end.checked_add(3)? & !3;
                                continue;
                            }
                            let busy =
                                tree.range(stub_key(next.saturating_sub(7)), stub_key(next + 8))?;
                            if let Some((key, _)) = busy.last() {
                                next = (*key as u64).checked_add(8)?;
                                continue;
                            }
                            let va = address.checked_add(next.checked_sub(offset)?)?;
                            let site_va = provider
                                .address
                                .checked_add(site.checked_sub(provider.offset)?)?;
                            if let (Some(to), Some(back)) =
                                (branch(site_va, va), branch(va + 4, site_va + 4))
                            {
                                found = Some((next, to, back));
                                break;
                            }
                            break;
                        }
                        if found.is_some() {
                            break;
                        }
                    }
                    let Some((next, applied, back)) = found else {
                        miss = Miss::Capacity;
                        return None;
                    };
                    repairs.extend([
                        write(site, applied),
                        write(next, old.original),
                        write(next + 4, back),
                    ]);
                    provider.rewrites[index].applied = applied;
                    provider.rewrites[index].stub = Some(next);
                    tree.set(stub_key(stub), None)?;
                    tree.set(stub_key(next), Some(&stub_value(owner, site)))?;
                    tree.set(u128::from(owner), Some(&encode_section(&provider)))?;
                    // Also prove loader ownership of the retired range, even
                    // where the native body copy supplies its final bytes.
                    for at in [stub, stub + 4] {
                        let value = u32::from_le_bytes(
                            preview
                                .read(usize::try_from(at).ok()?..usize::try_from(at + 4).ok()?)?
                                .try_into()
                                .ok()?,
                        );
                        repairs.push(write(at, value));
                    }
                    break;
                }
                if intersects((base, slot_end), (stub, stub_end)) {
                    repairs.push(write(stub, crate::record::word(&image, stub)?));
                    repairs.push(write(stub + 4, crate::record::word(&image, stub + 4)?));
                }
            }
        }
        let mut checked = 0;
        for mut work in works {
            let section = &mut work.section;
            let code = read(
                &preview,
                &repairs,
                section.offset,
                usize::try_from(work.len).ok()?,
            )?;
            checked += work.len;
            let candidates = sites(section, &work.mapping, &code, options);
            // A full link places stubs in groups after the output section's
            // last input section (or this one's when out of reach), and
            // reserves room for every site. Only a site set and body length
            // a full link would lay out the same way keeps its old stubs.
            let old = std::mem::take(&mut section.rewrites);
            if work.len != section.len && old.iter().any(|rewrite| rewrite.stub.is_some()) {
                return None;
            }
            // Unused stub room after the body reads as zeros, where the slot
            // refill would write code fill: keep it, or relink if it moves.
            let mut at = section.offset.checked_add(section.len)?.checked_add(3)? & !3;
            while at.checked_add(4)? <= section.offset.checked_add(work.room)? {
                if crate::record::word(&image, at)? == 0 {
                    if work.len != section.len {
                        return None;
                    }
                    repairs.push(write(at, 0));
                }
                at += 4;
            }
            for relative in candidates {
                let site = section.offset.checked_add(relative as u64)?;
                let address = section.address.checked_add(relative as u64)?;
                if options.adr {
                    let start = site.checked_sub(12)?;
                    let mut code = read(&preview, &repairs, start, 16)?;
                    let before = code.clone();
                    if bald_aarch64_errata::adr_fix(&mut code, 12, address) {
                        for (index, (old, new)) in before
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .zip(code.as_chunks::<4>().0)
                            .enumerate()
                        {
                            if old != new {
                                let offset = start + index as u64 * 4;
                                let original = u32::from_le_bytes(*old);
                                let applied = u32::from_le_bytes(*new);
                                repairs.push(write(offset, applied));
                                section.rewrites.push(Rewrite {
                                    offset,
                                    original,
                                    applied,
                                    stub: None,
                                });
                            }
                        }
                        continue;
                    }
                }
                let next = old
                    .iter()
                    .find(|rewrite| rewrite.offset == site)
                    .and_then(|rewrite| rewrite.stub)?;
                let stub_address = crate::view::address(&image, next)?;
                let original =
                    u32::from_le_bytes(read(&preview, &repairs, site, 4)?.try_into().ok()?);
                let applied = branch(address, stub_address)?;
                repairs.extend([
                    write(site, applied),
                    write(next, original),
                    write(next + 4, branch(stub_address + 4, address + 4)?),
                ]);
                section.rewrites.push(Rewrite {
                    offset: site,
                    original,
                    applied,
                    stub: Some(next),
                });
                tree.set(stub_key(next), Some(&stub_value(section.offset, site)))?;
            }
            let key = |rewrites: &[Rewrite]| {
                let mut key: Vec<_> = rewrites.iter().map(|r| (r.offset, r.stub)).collect();
                key.sort_unstable();
                key
            };
            if key(&old) != key(&section.rewrites) {
                return None;
            }
            section.len = work.len;
            if !section.rewrites.is_empty() {
                tree.set(u128::from(section.offset), Some(&encode_section(section)))?;
            }
        }
        drop(preview);
        // Later repairs replace earlier preview/preservation words. Publish
        // one final write per instruction, retaining the loader overlap proof.
        let final_words: std::collections::BTreeMap<_, _> = repairs
            .into_iter()
            .map(|word| (word.output_offset, word))
            .collect();
        plan.output.repairs.extend(final_words.into_values());
        let changed = tree.root() != loaded.code_root;
        plan.cache.code_root = changed.then_some(tree.root());
        Some(Pending {
            bytes: checked,
            changed,
        })
    })();
    result.ok_or(miss)
}

fn verify_stub(image: &[u8], section: &Section, rewrite: &Rewrite) -> Option<()> {
    let stub = rewrite.stub?;
    let site_va = section
        .address
        .checked_add(rewrite.offset.checked_sub(section.offset)?)?;
    let stub_va = crate::view::address(image, stub)?;
    (crate::record::word(image, rewrite.offset)? == rewrite.applied
        && rewrite.applied == branch(site_va, stub_va)?
        && crate::record::word(image, stub)? == rewrite.original
        && crate::record::word(image, stub + 4)? == branch(stub_va + 4, site_va + 4)?)
    .then_some(())
}
