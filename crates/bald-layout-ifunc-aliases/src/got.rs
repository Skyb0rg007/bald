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
