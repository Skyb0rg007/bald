//! Merge GOT demands while retaining the target's IFUNC resolver policy.
use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, GlobalId};
use bald_layout_types::IpltTable;
use bald_resolve_types::Resolution;

pub fn merge(
    got: &mut GotTable,
    entries: &[GotEntry],
    deferred: bool,
    (files, resolution, flags, iplt): (&[FileRef<'_>], &Resolution<'_>, &[u8], &IpltTable),
    (arch, lld, pic, canonical, has_ifuncs): (Arch, bool, bool, bool, bool),
    imported: impl Fn(GlobalId) -> bool,
) -> anyhow::Result<()> {
    let retain = |target| {
        super::retain_got_address((files, flags, iplt), target, (arch, lld, pic, canonical), has_ifuncs, &imported)
    };
    if deferred
        && got.extend_global_targets(
            entries.iter().map(|entry| {
                let GotEntry::Addr(GotTarget::Global(global)) = *entry else { unreachable!() };
                global
            }),
            |global| retain(GotTarget::Global(global)),
        )
    {
        return Ok(());
    }
    if got.extend_global_addresses(entries, |id| flags[id.index()] & bald_reloc_scan::GF_IFUNC == 0) {
        return Ok(());
    }
    for &key in entries {
        if let bald_got_types::GotEntry::Addr(target) = key
            && !retain(target)
        {
            continue;
        }
        if let bald_got_types::GotEntry::AddrAt(file, site)
        | bald_got_types::GotEntry::DtpOffAt(file, site)
        | bald_got_types::GotEntry::TpOffAt(file, site) = key
        {
            let object = &files[file.index()];
            let relocation = object.relas_for(site.section().index())?.at(site.relocation().index());
            let symbol = bald_input_types::SymbolId::from_u32(relocation.sym());
            let target = if symbol.index() < object.first_global {
                bald_got_types::GotTarget::Local(file, symbol)
            } else {
                bald_got_types::GotTarget::Global(
                    resolution.file_globals[file.index()][symbol.index() - object.first_global],
                )
            };
            if matches!(key, bald_got_types::GotEntry::DtpOffAt(..)) {
                got.add_dtpoff_at(key, target, relocation.r_addend);
            } else if matches!(key, bald_got_types::GotEntry::TpOffAt(..)) {
                got.add_tpoff_at(key, target, relocation.r_addend);
            } else {
                got.add_address_at(key, target, relocation.r_addend);
            }
        } else {
            got.add(key);
        }
    }
    Ok(())
}

/// GOT demands across files before one merge is worth all workers: a Rust
/// debug link has two million, as rustc's `-Z plt=no` sends every call to
/// another crate through the GOT.
const PARALLEL_DEMANDS: usize = 1 << 18;

/// Every file's demands at once, when each is a plain global address the
/// dense table holds (what [`merge`]'s first fast path takes file by file).
/// Each global's slot goes to its first demand in file order, as the serial
/// merge would place it. Returns false, changing nothing, otherwise.
pub fn merge_all_global_addresses(got: &mut GotTable, tables: &[&[GotEntry]], flags: &[u8]) -> bool {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    if tables.iter().map(|table| table.len()).sum::<usize>() < PARALLEL_DEMANDS || tables.len() >= 1 << 31 {
        return false;
    }
    let word = got.word;
    let Some((slots, entries, size)) = got.dense_global_parts() else { return false };
    let globals = slots.len();
    let plain = |entry: &GotEntry| {
        matches!(entry, GotEntry::Addr(GotTarget::Global(global))
            if global.index() < globals && flags[global.index()] & bald_reloc_scan::GF_IFUNC == 0)
    };
    if !tables.par_iter().all(|table| table.len() < 1 << 32 && table.iter().all(plain)) {
        return false;
    }
    let global = |entry: &GotEntry| {
        let GotEntry::Addr(GotTarget::Global(global)) = entry else { unreachable!("checked above") };
        global.index()
    };
    // Each unset global's first demand, as (file, position); then its slot.
    let point = |file: usize, position: usize| ((file as u64) << 32) | position as u64;
    let first: Vec<AtomicU64> = slots.par_iter().map(|&slot| AtomicU64::new(slot)).collect();
    let taken: Vec<bool> = slots.par_iter().map(|&slot| slot != bald_got_types::NO_ADDRESS).collect();
    tables.par_iter().enumerate().for_each(|(file, table)| {
        for (position, entry) in table.iter().enumerate() {
            let index = global(entry);
            let here = point(file, position);
            if !taken[index] && here < first[index].load(Relaxed) {
                first[index].fetch_min(here, Relaxed);
            }
        }
    });
    let owns = |file: usize, position: usize, entry: &GotEntry| {
        let index = global(entry);
        !taken[index] && first[index].load(Relaxed) == point(file, position)
    };
    let counts: Vec<usize> = (tables.par_iter().enumerate())
        .map(|(file, table)| table.iter().enumerate().filter(|&(position, entry)| owns(file, position, entry)).count())
        .collect();
    let base = entries.len();
    let total: usize = counts.iter().sum();
    entries.resize(base + total, (GotEntry::TlsLdIndex, 0));
    let start = *size;
    // Each file's new entries, in their own slice of `entries`.
    let mut parts = Vec::with_capacity(tables.len());
    let mut rest = &mut entries[base..];
    let mut next = 0u64;
    for &count in &counts {
        let (part, tail) = rest.split_at_mut(count);
        parts.push((part, start + next * word));
        next += count as u64;
        rest = tail;
    }
    // Every file fills its own entries; `owns` still reads `first` here.
    parts.into_par_iter().zip(tables.par_iter().enumerate()).for_each(|((part, mut offset), (file, table))| {
        let mut out = part.iter_mut();
        for (position, entry) in table.iter().enumerate() {
            if owns(file, position, entry) {
                *out.next().expect("counted") = (*entry, offset);
                offset += word;
            }
        }
    });
    // Then each new slot's offset replaces its global's first demand.
    entries[base..].par_iter().for_each(|(entry, offset)| first[global(entry)].store(*offset, Relaxed));
    slots.par_iter_mut().zip(first.par_iter()).for_each(|(slot, value)| *slot = value.load(Relaxed));
    *size = start + total as u64 * word;
    true
}
