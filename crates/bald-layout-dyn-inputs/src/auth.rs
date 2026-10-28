//! Authenticated words always need a runtime signing relocation, even in ET_EXEC.
use anyhow::{Result, bail};
use bald_aarch64_pauth_relocs::{Kind, kind};
use bald_elf_types::{SHF_ALLOC, SHT_RELA};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, FileRef, InputSymbolId, SectionRelocationId, SymbolId};
use bald_layout_placement::{DROPPED, Placement};
use bald_layout_script_types::OutSecs;
use bald_layout_types::DynInfo;
use bald_resolve_types::Resolution;

pub fn record(
    got: &mut GotTable,
    file: FileId,
    site: SectionRelocationId,
    target: GotTarget,
    rtype: u32,
) -> bool {
    let Some(kind) = kind(rtype) else {
        return false;
    };
    let auth = got.auth.get_or_insert_with(Default::default);
    match kind {
        Kind::Absolute => auth.absolute.push((file, site)),
        Kind::Address => {
            auth.addresses.insert(target);
            got.add(GotEntry::Addr(target));
        }
        Kind::Descriptor => {
            auth.descriptors.insert(target);
            got.add(GotEntry::TlsDesc(target));
        }
    }
    true
}

/// The ABI permits diagnosing mixed signed/unsigned slots. Like LLD, do so
/// by the resolved symbol, across files and only in live allocated sections.
#[cold]
pub fn validate(
    got: &GotTable,
    files: &[FileRef],
    resolution: &Resolution,
    placements: &[&mut [Placement]],
) -> Result<()> {
    let auth = got.auth.as_ref().unwrap();
    if auth.addresses.is_empty() && auth.descriptors.is_empty() {
        return Ok(());
    }
    for (index, object) in files.iter().enumerate() {
        for (section, header) in object.sections.iter().enumerate() {
            if header.sh_flags & SHF_ALLOC == 0 || placements[index][section].out_sec == DROPPED {
                continue;
            }
            let relocations = object.relas_for(section)?;
            for i in 0..relocations.len() {
                let relocation = relocations.at(i);
                let rtype = relocation.rtype();
                let address = matches!(rtype, 300..=313);
                let descriptor = matches!(rtype, 560..=569);
                if !address && !descriptor {
                    continue;
                }
                let target = bald_reloc::got_target(
                    object,
                    resolution,
                    InputSymbolId::new(
                        FileId::from_usize_unchecked(index),
                        SymbolId::from_u32(relocation.sym()),
                    ),
                )?;
                if address && auth.addresses.contains(&target)
                    || descriptor && auth.descriptors.contains(&target)
                {
                    let name = object.sym_name(&object.symbols[relocation.sym() as usize]);
                    bail!(
                        "both AUTH and non-AUTH {} entries for '{}' requested; the ABI requires a consistent slot signing schema",
                        if address { "GOT" } else { "TLSDESC" },
                        String::from_utf8_lossy(name)
                    );
                }
            }
        }
    }
    Ok(())
}

/// A dynamic link uses its normal .rela.dyn; a static executable still
/// needs a table for its startup signing routine, without inventing .dynamic.
pub fn configure(got: &mut GotTable, dynamic: Option<&DynInfo>, outsecs: &mut OutSecs) {
    let Some(auth) = &mut got.auth else {
        return;
    };
    if let Some(plan) = &auth.packing {
        let index = outsecs.get_sec(
            b".relr.auth.dyn",
            SHF_ALLOC,
            bald_aarch64_pauth_relocs::SHT_AARCH64_AUTH_RELR,
        );
        let section = &mut outsecs.secs[index];
        section.size = plan.bytes;
        section.entsize = 8;
        section.set_generated_alignment(8);
        auth.packed_section = Some(index);
    }
    auth.section = if let Some(dynamic) = dynamic {
        dynamic.layout.rela_dyn_sec
    } else {
        let index = outsecs.get_sec(b".rela.dyn", SHF_ALLOC, SHT_RELA);
        outsecs.secs[index].size = auth.count() * 24;
        outsecs.secs[index].set_generated_alignment(8);
        outsecs.secs[index].entsize = 24;
        Some(index)
    };
}

/// Signing a pointer writes its final output bytes, so script permissions apply.
pub fn textrel(
    got: &GotTable,
    _files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[bald_layout_merge_types::OutputSection],
) -> Option<(usize, SectionRelocationId)> {
    got.auth
        .as_ref()?
        .absolute
        .iter()
        .find_map(|&(file, site)| {
            if got
                .auth
                .as_ref()?
                .unsigned
                .contains_key(&bald_got_types::auth::AuthSite::Absolute(file, site))
            {
                return None;
            }
            let placement = &placements[file.index()][site.section().index()];
            (outsecs[placement.out_sec.output_index()].flags & bald_elf_types::SHF_WRITE == 0)
                .then_some((file.index(), site))
        })
}
