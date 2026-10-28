use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_arch_dynamic::{
    irelative_in_rela_dyn, r_abs64, r_copy, r_dtpmod, r_dtpoff, r_glob_dat, r_irelative,
    r_relative, r_tlsdesc, r_tpoff64,
};
use bald_elf_types::{Arch, STT_SECTION};
use bald_error::InternalErrorExt as _;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_origins as origins;
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId, SymbolId,
    SymbolValue,
};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, MERGE_SEC, Placement, legacy};
use bald_layout_types::{
    CopyAlias, CopyRelocation, DynsymMap, GlobalSet, IfuncSections, IpltTable,
};
use bald_output_plt::{RelAddends, put_reloc};
use bald_resolve_types::Resolution;
use rayon::prelude::*;

#[derive(Clone, Copy)]
pub struct RelocationLayout<'view, 'link> {
    pub compare_reused: bool,
    pub cet: Option<(
        &'view bald_relink_reuse::Session,
        [u8; 16],
        bald_input_cache_state::CacheRead<'link>,
    )>,
    pub arch: Arch,
    pub lld: bool,
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub got: &'view GotTable,
    pub got_addr: u64,
    pub got_sec: Option<OutputSectionId>,
    pub iplt_resolvers: &'view [u64],
    pub iplt: &'view IpltTable,
    pub ifunc_sections: Option<IfuncSections>,
    pub abs64_sites: &'view [Vec<SectionRelocationId>],
    pub auth_data_sites: Option<&'view bald_layout_types::AuthDataSites>,
    pub global_flags: &'view [u8],
    pub merge: &'view [FragMap<'link>],
    pub values: &'view [&'link [SymbolValue]],
    pub tls_base: u64,
    pub pie: bool,
    pub shared: bool,
    pub addends: &'view RelAddends,
    pub deletions: &'view Deletions,
}

impl RelocationLayout<'_, '_> {
    fn put(&self, out: &mut [u8], offset: &mut usize, relocation: Rela) -> Result<()> {
        let addends = Some((self.outsecs, self.addends));
        Ok(put_reloc(out, self.arch, addends, offset, relocation)?)
    }
}

#[derive(Clone, Copy)]
pub struct RelocationInfo<'a> {
    pub auth_relr: bool,
    pub rela_dyn_sec: Option<OutputSectionId>,
    pub relr_dyn_sec: Option<OutputSectionId>,
    pub rela_plt_sec: Option<OutputSectionId>,
    pub relacount: u64,
    pub plt_symbol_count: usize,
    pub glob_dat: &'a [GlobalId],
    pub copies: &'a [CopyRelocation],
    pub copy_aliases: &'a [CopyAlias],
    pub preemptible: &'a GlobalSet,
    pub dynsym_map: &'a DynsymMap,
    /// With no loader, static PIE TLS uses module 1.
    pub loader: bool,
}

pub fn write_iplt(
    out: &mut [u8],
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
) -> Result<()> {
    // IRELATIVE follows JUMP_SLOT so resolvers can call the PLT.
    let Some(rela_plt_sec) = dynamic.rela_plt_sec else {
        return Ok(());
    };
    if layout.iplt_resolvers.is_empty() || irelative_in_rela_dyn(layout.arch) {
        return Ok(());
    }
    let Some(ifunc_sections) = layout.ifunc_sections else {
        return Ok(());
    };
    let rela_plt = &layout.outsecs[rela_plt_sec];
    if rela_plt.is_nobits() {
        return Ok(());
    }
    let word_size = layout.arch.word_size();
    let stride = layout.arch.reloc_entry_size();
    let igot = &layout.outsecs[ifunc_sections.igot];
    let mut offset = (rela_plt.offset + dynamic.plt_symbol_count as u64 * stride).get() as usize;
    for (index, &resolver) in layout.iplt_resolvers.iter().enumerate() {
        let relocation = Rela {
            r_offset: igot.addr + index as u64 * word_size,
            r_info: r_irelative(layout.arch) as u64,
            r_addend: resolver as i64,
        };
        layout.put(out, &mut offset, relocation)?;
    }
    Ok(())
}

pub fn write_dynamic<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
) -> Result<()> {
    let Some(rela_dyn_sec) = dynamic.rela_dyn_sec else {
        // A fully packed image can have RELR without a RELA section. Only
        // the enabled CET producer needs this otherwise unnecessary walk.
        if layout.cet.is_some() && layout.pie && dynamic.relr_dyn_sec.is_some() {
            let mut unused = 0;
            write_pie_relative::<Track>(out, files, resolution, layout, dynamic, &mut unused)?;
        }
        return Ok(());
    };
    let rela_dyn = &layout.outsecs[rela_dyn_sec];
    if rela_dyn.is_nobits() {
        return Ok(());
    }
    // DT_RELACOUNT reserves the relative prefix despite interleaved discovery.
    let stride = layout.arch.reloc_entry_size() as usize;
    let mut relative_offset = rela_dyn.offset.get() as usize;
    let mut symbolic_offset = rela_dyn.offset.get() as usize + dynamic.relacount as usize * stride;
    write_imports_and_ifuncs(out, resolution, layout, dynamic, &mut symbolic_offset)?;
    write_tls(out, resolution, layout, dynamic, &mut symbolic_offset)?;
    let auth = bald_aarch64_pauth_got::DynamicGot {
        got: layout.got,
        got_sec: layout.got_sec,
        files,
        global_flags: layout.global_flags,
        values: layout.values,
        iplt: layout.iplt,
        iplt_resolvers: layout.iplt_resolvers,
        got_addr: layout.got_addr,
        outsecs: layout.outsecs,
        placements: layout.placements,
        deletions: layout.deletions,
    };
    let auth_got_backed = dynamic.auth_relr && auth.file_backed();
    bald_aarch64_pauth_got::write_dynamic(resolution, auth, dynamic.dynsym_map, false, |r| {
        if auth_got_backed
            && r.rtype() == bald_aarch64_pauth::R_AARCH64_AUTH_RELATIVE
            && bald_aarch64_auth_relr::packable(r.r_offset, r.r_addend as u64)
        {
            return Ok(());
        }
        layout.put(out, &mut symbolic_offset, r)
    })?;
    let (symbolic, irelative, tp_words) = if layout.pie {
        if layout.cet.is_some() {
            write_pie_relative::<Track>(
                out,
                files,
                resolution,
                layout,
                dynamic,
                &mut relative_offset,
            )?
        } else {
            write_pie_relative::<Ignore>(
                out,
                files,
                resolution,
                layout,
                dynamic,
                &mut relative_offset,
            )?
        }
    } else {
        let symbolic = collect_non_pie_symbolic(files, resolution, layout, dynamic)?;
        (symbolic, Vec::new(), Vec::new())
    };
    let prefix = (rela_dyn.offset.get(), dynamic.relacount, stride);
    bald_output_record_copy::coverage::check_end(prefix, relative_offset)?;
    for (address, global_index, kind, addend) in symbolic {
        let global = GlobalId::from_u32(global_index);
        let symbol = dynamic.dynsym_map.get(global).with_internal_context(|| {
            let name = String::from_utf8_lossy(resolution.globals[global.index()].name);
            format!("internal error: a dynamic relocation names `{name}`, not in .dynsym")
        })?;
        let relocation = Rela {
            r_offset: address,
            r_info: ((symbol.get() as u64) << 32) | kind as u64,
            r_addend: addend,
        };
        layout.put(out, &mut symbolic_offset, relocation)?;
    }
    for (address, offset) in tp_words {
        let relocation = Rela {
            r_offset: address,
            r_info: r_tpoff64(layout.arch) as u64,
            r_addend: offset,
        };
        layout.put(out, &mut symbolic_offset, relocation)?;
    }
    if let Some(sites) = layout.auth_data_sites {
        write_auth_data(
            out,
            files,
            resolution,
            layout,
            dynamic,
            sites,
            &mut symbolic_offset,
            false,
        )?;
    }
    for (address, value) in irelative {
        let relocation = Rela {
            r_offset: address,
            r_info: r_irelative(layout.arch) as u64,
            r_addend: value,
        };
        layout.put(out, &mut symbolic_offset, relocation)?;
    }
    write_ifunc_records(out, layout, dynamic, &mut symbolic_offset)?;
    bald_aarch64_pauth_got::write_dynamic(resolution, auth, dynamic.dynsym_map, true, |r| {
        layout.put(out, &mut symbolic_offset, r)
    })?;
    if let Some(sites) = layout.auth_data_sites {
        write_auth_data(
            out,
            files,
            resolution,
            layout,
            dynamic,
            sites,
            &mut symbolic_offset,
            true,
        )?;
    }
    Ok(())
}

fn write_imports_and_ifuncs(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    let mut emit = |global_index: bald_input_types::GlobalId, slot, addend| {
        layout.put(
            out,
            offset,
            Rela {
                r_offset: layout.got_addr + slot,
                r_info: ((dynamic.dynsym_map.index(global_index).get() as u64) << 32)
                    | r_glob_dat(layout.arch) as u64,
                r_addend: addend,
            },
        )
    };
    for &global_index in dynamic.glob_dat {
        let entry = GotEntry::Addr(GotTarget::global(global_index));
        match layout.got.offsets.get(&entry) {
            Some(&slot) => emit(global_index, slot, 0)?,
            None if layout.got.addends.is_some()
                || layout
                    .got
                    .offsets
                    .contains_key(&GotEntry::AuthAddr(GotTarget::global(global_index))) => {}
            None => bail!(
                "internal error: no GOT slot for import {}",
                String::from_utf8_lossy(resolution.globals[global_index.index()].name)
            ),
        }
    }
    if layout.got.addends.is_some() {
        let imports = GlobalSet::from_slice(dynamic.glob_dat, resolution.globals.len());
        for &(entry, slot) in &layout.got.entries {
            if matches!(entry, GotEntry::AddrAt(..))
                && let Some((GotTarget::Global(global), addend)) = layout.got.address_entry(entry)
                && imports.contains(&global)
            {
                emit(global, slot, addend)?;
            }
        }
    }
    let copy = |r_offset, symbol: u64| Rela {
        r_offset,
        r_info: (symbol << 32) | r_copy(layout.arch) as u64,
        r_addend: 0,
    };
    for record in dynamic.copies.iter().filter(|record| !record.duplicate) {
        let symbol = dynamic.dynsym_map.index(record.global).get() as u64;
        layout.put(out, offset, copy(record.address, symbol))?;
    }
    // A slot whose largest object only aliases the copied names is copied
    for alias in dynamic
        .copy_aliases
        .iter()
        .filter(|alias| alias.copy_record)
    {
        let address = dynamic.copies[alias.copy.index()].address;
        layout.put(out, offset, copy(address, alias.index.get().into()))?;
    }
    Ok(())
}

#[expect(clippy::wildcard_enum_match_arm)]
fn write_ifunc_records(
    out: &mut [u8],
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    // A static PIE has no loader or JMPREL reader, so its IFUNC records ride
    // in `.rela.dyn`, where startup's own relocation loop finds them.
    if (dynamic.rela_plt_sec.is_none() || irelative_in_rela_dyn(layout.arch))
        && !layout.iplt_resolvers.is_empty()
    {
        let Some(ifunc_sections) = layout.ifunc_sections else {
            return Ok(());
        };
        let igot = &layout.outsecs[ifunc_sections.igot];
        // An ELFv1 slot is a descriptor (`R_PPC64_JMP_IREL`).
        let word_size = match layout.arch {
            Arch::Ppc64V1 => bald_elf_ppc64::V1_DESCRIPTOR,
            _ => layout.arch.word_size(),
        };
        for (index, &resolver) in layout.iplt_resolvers.iter().enumerate() {
            layout.put(
                out,
                offset,
                Rela {
                    r_offset: igot.addr + index as u64 * word_size,
                    r_info: r_irelative(layout.arch) as u64,
                    r_addend: resolver as i64,
                },
            )?;
        }
    }
    Ok(())
}

fn write_tls(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    let tls_base = layout.tls_base;
    for &(entry, got_offset) in &layout.got.entries {
        let address = layout.got_addr + got_offset;
        match entry {
            GotEntry::TpOff(_) | GotEntry::TpOffAt(..) | GotEntry::NegTpOff(_) => {
                let (target, addend) = if let GotEntry::NegTpOff(target) = entry {
                    (target, 0)
                } else {
                    layout
                        .got
                        .tpoff_entry(entry)
                        .internal_context("internal error: missing GOT TP-relative target")?
                };
                // i386's negated slot has its own type, and the loader adds
                // the block's offset where it subtracts it for the other.
                let negated = matches!(entry, GotEntry::NegTpOff(_));
                let relocation_type = if negated {
                    u64::from(bald_elf_types::R_386_TLS_TPOFF32)
                } else {
                    r_tpoff64(layout.arch) as u64
                };
                if let Some(symbol) =
                    bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map)
                {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: ((symbol.get() as u64) << 32) | relocation_type,
                            r_addend: addend,
                        },
                    )?;
                } else if layout.shared {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: relocation_type,
                            r_addend: (bald_reloc::got_target_value(
                                target,
                                resolution,
                                layout.values,
                            )
                            .wrapping_sub(tls_base) as i64)
                                .wrapping_add(addend)
                                .wrapping_mul(if negated { -1 } else { 1 }),
                        },
                    )?;
                }
            }
            GotEntry::DtpOff(_) | GotEntry::DtpOffAt(..) => {
                let (target, addend) = layout
                    .got
                    .dtpoff_entry(entry)
                    .internal_context("internal error: missing GOT DTP-relative target")?;
                if let Some(symbol) =
                    bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map)
                {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: ((symbol.get() as u64) << 32) | r_dtpoff(layout.arch) as u64,
                            r_addend: addend,
                        },
                    )?;
                }
            }
            GotEntry::TlsIndex(target) => {
                let dtpmod = r_dtpmod(layout.arch) as u64;
                if let Some(symbol) =
                    bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map)
                {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: ((symbol.get() as u64) << 32) | dtpmod,
                            r_addend: 0,
                        },
                    )?;
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address + layout.arch.word_size(),
                            r_info: ((symbol.get() as u64) << 32) | r_dtpoff(layout.arch) as u64,
                            r_addend: 0,
                        },
                    )?;
                } else if dynamic.loader {
                    // The offset half is a link-time constant; only the module
                    // id needs the loader.
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: dtpmod,
                            r_addend: 0,
                        },
                    )?;
                }
            }
            GotEntry::TlsLdIndex if !dynamic.loader => {}
            GotEntry::TlsLdIndex => layout.put(
                out,
                offset,
                Rela {
                    r_offset: address,
                    r_info: r_dtpmod(layout.arch) as u64,
                    r_addend: 0,
                },
            )?,
            GotEntry::TlsDesc(target) | GotEntry::AuthTlsDesc(target) => {
                let (symbol, addend) = match bald_reloc::got_target_dynsym(
                    target,
                    layout.global_flags,
                    dynamic.dynsym_map,
                ) {
                    Some(symbol) => ((symbol.get() as u64) << 32, 0),
                    None => (
                        0,
                        bald_reloc::got_target_value(target, resolution, layout.values)
                            .wrapping_sub(tls_base) as i64,
                    ),
                };
                layout.put(
                    out,
                    offset,
                    Rela {
                        r_offset: address,
                        r_info: symbol
                            | if matches!(entry, GotEntry::AuthTlsDesc(_)) {
                                u64::from(bald_aarch64_pauth::R_AARCH64_AUTH_TLSDESC)
                            } else {
                                r_tlsdesc(layout.arch) as u64
                            },
                        r_addend: addend,
                    },
                )?;
            }
            GotEntry::Addr(_) | GotEntry::AddrAt(..) | GotEntry::AuthAddr(_) => {}
        }
    }
    Ok(())
}

/// A symbolic dynamic record: place, global, record type and addend.
type Symbolic = (u64, u32, u32, i64);

/// An i386 IRELATIVE record: the place and the resolver address plus addend.
type Irelative = (u64, i64);

/// The record type for an absolute site bound by the loader: the word
/// relocation, except that a SIZE relocation stays one (the loader stores
/// the definition's `st_size`), and so does an i386 PIE's R_386_PC32.
fn symbolic_type(arch: Arch, rtype: u32) -> u32 {
    if bald_reloc::loader_type_site(arch, rtype) {
        rtype
    } else {
        r_abs64(arch)
    }
}

/// One input file's discoveries, in its own site order: base-relative
/// records destined for the `.rela.dyn` prefix and symbolic references
/// written after it.
trait Capture {
    const ENABLED: bool;
    type Rows: Default + Send;
    fn add(rows: &mut Self::Rows, site: bald_elf_incr_loader::Site);
    fn publish(
        rows: &mut Self::Rows,
        session: &bald_relink_reuse::Session,
        generation: [u8; 16],
        path: &str,
        member: &str,
        offset: u64,
    );
}
struct Ignore;
impl Capture for Ignore {
    const ENABLED: bool = false;
    type Rows = ();
    fn add(_: &mut (), _: bald_elf_incr_loader::Site) {}
    fn publish(_: &mut (), _: &bald_relink_reuse::Session, _: [u8; 16], _: &str, _: &str, _: u64) {}
}
struct Track;
impl Capture for Track {
    const ENABLED: bool = true;
    type Rows = Vec<bald_elf_incr_loader::Site>;
    fn add(rows: &mut Self::Rows, site: bald_elf_incr_loader::Site) {
        rows.push(site);
    }
    fn publish(
        rows: &mut Self::Rows,
        session: &bald_relink_reuse::Session,
        generation: [u8; 16],
        path: &str,
        member: &str,
        offset: u64,
    ) {
        let mut sites = std::mem::take(rows);
        if sites.is_empty() {
            return;
        }
        for site in &mut sites {
            if let Some(index) = site.row {
                site.row = Some(offset + index * 24);
            }
        }
        let _ = bald_elf_incr_loader::record(session, generation, path, member, sites);
    }
}
// The ordinary specialization retains exactly the old run representation:
// its capture field is zero-sized, with no additional per-input allocation.
struct FileRelocations<C: Capture = Ignore> {
    relative: Vec<Rela>,
    cet: C::Rows,
    symbolic: Vec<Symbolic>,
    /// i386 R_386_IRELATIVE records for words naming an IFUNC.
    irelative: Vec<Irelative>,
    /// ppc64 TPREL64 records with no symbol ([`bald_reloc_scan::tp_word`]).
    tp_words: Vec<Irelative>,
}

fn pie_file_relocations<C: Capture>(
    file_index: usize,
    object: &FileRef,
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    relr_active: bool,
) -> Result<FileRelocations<C>> {
    let sites = &layout.abs64_sites[file_index];
    let words = (dynamic.preemptible, layout.global_flags);
    // At most one record per site; reserving that bound once spares the
    // regrowth copies, and capacity never written is never faulted in.
    let mut found = FileRelocations {
        relative: Vec::with_capacity(if relr_active { 0 } else { sites.len() }),
        cet: C::Rows::default(),
        symbolic: Vec::new(),
        irelative: Vec::new(),
        tp_words: Vec::new(),
    };
    for &site in sites {
        let section_index = site.section().index();
        let placement = &layout.placements[file_index][section_index];
        let output_section = &layout.outsecs[placement.out_sec.output_index()];
        let relas = object.relas_for(section_index)?;
        let relocation = &relas.at(site.relocation().index());
        let name = &output_section.name;
        let r_offset = layout.deletions.remap(
            InputSectionId::new(FileId::from_usize_unchecked(file_index), site.section()),
            relocation.r_offset,
        );
        let r_offset = legacy::offset(object, section_index, name, r_offset)?;
        let address = output_section.addr + placement.offset + r_offset;
        let target = InputSymbolId::new(
            FileId::from_usize_unchecked(file_index),
            SymbolId::from_u32(relocation.sym()),
        );
        if bald_reloc::base_relative_site(
            object,
            resolution,
            layout.global_flags,
            target,
            (layout.arch, layout.lld.then_some(layout.iplt)),
            (relocation.rtype(), relocation.r_addend),
        ) {
            let symbol_id = target.sym;
            let symbol = &object.symbols[symbol_id.index()];
            let effective_section = object.sym_real_section(symbol_id.index());
            let value = if bald_reloc::got_address_site(layout.arch, relocation.rtype()) {
                let key = bald_reloc::got_target(object, resolution, target)?;
                (layout.got_addr + layout.got.offset_of(GotEntry::TpOff(key))?)
                    .wrapping_add_signed(relocation.r_addend)
            } else {
                match effective_section {
                    Some(section_index)
                        if symbol.sym_type() == STT_SECTION
                            && layout.placements[file_index][section_index.index()].out_sec
                                == MERGE_SEC =>
                    {
                        let placement = &layout.placements[file_index][section_index.index()];
                        layout.merge[placement.merge_map().index()]
                            .map_addr(
                                layout.outsecs,
                                symbol.st_value.wrapping_add(relocation.r_addend as u64),
                            )
                            .map_err(|error| anyhow::anyhow!("{}: {error}", object.name))?
                    }
                    _ => {
                        let addend = bald_reloc::relaxed_addend(
                            object,
                            layout.deletions,
                            target,
                            relocation.r_addend,
                        );
                        layout.values[file_index][symbol_id.index()]
                            .resolved_value()
                            .wrapping_add_signed(addend)
                    }
                }
            };
            let rela = !relr_active
                || !bald_reloc::relr_word_site(layout.arch, relocation.rtype())
                || !bald_reloc::relr_input_packable(
                    output_section,
                    object.sections[section_index].sh_addralign,
                    r_offset,
                    layout.arch.word_size(),
                );
            if C::ENABLED && relocation.rtype() == bald_elf_types::R_X86_64_64 {
                C::add(
                    &mut found.cet,
                    bald_elf_incr_loader::Site {
                        section: site.section().index() as u32,
                        ordinal: site.relocation().index() as u32,
                        address,
                        row: rela.then_some(found.relative.len() as u64),
                    },
                );
            }
            if rela {
                found.relative.push(Rela {
                    r_offset: address,
                    r_info: r_relative(layout.arch) as u64,
                    r_addend: value as i64,
                });
            }
        } else if let Some(global_index) =
            bald_reloc::symbolic_word_gidx(object, resolution, words, section_index, target, true)
        {
            found.symbolic.push((
                address,
                global_index.get(),
                symbolic_type(layout.arch, relocation.rtype()),
                relocation.r_addend,
            ));
        } else if bald_reloc_scan::tp_word(layout.arch, relocation.rtype()) {
            let value = layout.values[file_index][relocation.sym() as usize].resolved_value();
            let value = value.wrapping_add_signed(relocation.r_addend);
            found
                .tp_words
                .push((address, value.wrapping_sub(layout.tls_base) as i64));
        } else if matches!(layout.arch, Arch::X86 | Arch::X86_64)
            && let Some(ifunc) =
                bald_reloc::irelative_site(object, resolution, layout.global_flags, target)
        {
            let resolver = layout.iplt.slots.get(&ifunc).map(|slot| slot.index());
            let resolver = resolver
                .and_then(|slot| layout.iplt_resolvers.get(slot))
                .internal_context("internal error: an IFUNC word without an .iplt stub")?;
            found.irelative.push((
                address,
                (*resolver as i64).wrapping_add(relocation.r_addend),
            ));
        }
    }
    Ok(found)
}

/// Write per-file record runs back to back from `offset`, in file order.
/// 64-bit records are self-contained, so disjoint runs are written in
/// parallel; 32-bit REL records also store addends into section bytes and
/// keep the serial writer.
fn put_relocation_runs<C: Capture>(
    out: &mut [u8],
    layout: RelocationLayout<'_, '_>,
    runs: &[FileRelocations<C>],
    offset: &mut usize,
) -> Result<()> {
    if layout.arch.is_32bit() {
        for relocation in runs.iter().flat_map(|run| &run.relative) {
            layout.put(out, offset, *relocation)?;
        }
        return Ok(());
    }
    const STRIDE: usize = core::mem::size_of::<Rela>();
    let total: usize = runs.iter().map(|run| run.relative.len()).sum();
    let end = offset
        .checked_add(total * STRIDE)
        .filter(|&end| end <= out.len())
        .internal_context("internal error: relative relocations overrun .rela.dyn")?;
    let mut region = &mut out[*offset..end];
    let mut pieces = Vec::with_capacity(runs.len());
    for run in runs {
        let (head, rest) = region.split_at_mut(run.relative.len() * STRIDE);
        pieces.push((head, run.relative.as_slice()));
        region = rest;
    }
    bald_output_record_copy::write(pieces, layout.compare_reused && !layout.arch.big_endian());
    *offset = end;
    Ok(())
}

fn write_pie_relative<C: Capture>(
    out: &mut [u8],
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    relative_offset: &mut usize,
) -> Result<(Vec<Symbolic>, Vec<Irelative>, Vec<Irelative>)> {
    let relr_active = dynamic.relr_dyn_sec.is_some();
    let mut runs = files
        .par_iter()
        .enumerate()
        .map(|(file_index, object)| {
            pie_file_relocations::<C>(file_index, object, resolution, layout, dynamic, relr_active)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    if dynamic.rela_dyn_sec.is_none()
        && runs.iter().any(|run| {
            !run.relative.is_empty()
                || !run.symbolic.is_empty()
                || !run.irelative.is_empty()
                || !run.tp_words.is_empty()
        })
    {
        bail!("internal error: loader records without a RELA section");
    }
    let start = *relative_offset;
    put_relocation_runs(out, layout, &runs, relative_offset)?;
    if C::ENABLED
        && let Some((session, generation, cache)) = layout.cet
    {
        cache.with_recorded_inputs(|notes| {
            let origins = origins::Origins::new(notes);
            let mut offset = start as u64;
            for (object, run) in files.iter().zip(&mut runs) {
                let (path, member) = object.origin.file_names(object.name);
                if let Some((path, member)) = origins.get(path, member.unwrap_or(""), object.data) {
                    C::publish(&mut run.cet, session, generation, path, member, offset);
                }
                offset += run.relative.len() as u64 * 24;
            }
        });
    }
    let irelative: Vec<Irelative> = runs
        .iter()
        .flat_map(|run| run.irelative.iter().copied())
        .collect();
    let tp_words = runs.iter().flat_map(|run| run.tp_words.iter().copied());
    let tp_words: Vec<Irelative> = tp_words.collect();
    let symbolic =
        bald_parallel_write::par_flatten(runs.into_iter().map(|run| run.symbolic).collect());
    // Local GOT slots holding base-relative addresses. Index imports once rather
    // than scanning the entire import list for each slot.
    let loader_slots = GlobalSet::from_slice(dynamic.glob_dat, resolution.globals.len());
    for &(entry, got_offset) in &layout.got.entries {
        let Some((target, addend)) = layout.got.address_entry(entry) else {
            continue;
        };
        let address = layout.got_addr + got_offset;
        let value = match target {
            GotTarget::Global(global_index) => {
                if loader_slots.contains(&global_index)
                    || layout.global_flags[global_index.index()] & bald_reloc_scan::GF_BASE_REL == 0
                {
                    continue;
                }
                resolution.globals[global_index.index()]
                    .value
                    .resolved_value()
            }
            GotTarget::Local(file, symbol) => {
                let input_symbol = &files[file.index()].symbols[symbol.index()];
                if input_symbol.is_abs() || input_symbol.is_undef() {
                    continue;
                }
                layout.values[file.index()][symbol.index()].resolved_value()
            }
        };
        if !relr_active {
            layout.put(
                out,
                relative_offset,
                Rela {
                    r_offset: address,
                    r_info: r_relative(layout.arch) as u64,
                    r_addend: value.wrapping_add(addend as u64) as i64,
                },
            )?;
        }
    }
    Ok((symbolic, irelative, tp_words))
}

fn non_pie_file_symbolic(
    file_index: usize,
    object: &FileRef,
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
) -> Result<Vec<Symbolic>> {
    let mut symbolic = Vec::new();
    let words = (dynamic.preemptible, layout.global_flags);
    for &site in &layout.abs64_sites[file_index] {
        let section_index = site.section().index();
        let placement = &layout.placements[file_index][section_index];
        let output_section = &layout.outsecs[placement.out_sec.output_index()];
        let relas = object.relas_for(section_index)?;
        let relocation = &relas.at(site.relocation().index());
        let target = InputSymbolId::new(
            FileId::from_usize_unchecked(file_index),
            SymbolId::from_u32(relocation.sym()),
        );
        let Some(global_index) = bald_reloc::symbolic_word_gidx(
            object,
            resolution,
            words,
            section_index,
            target,
            bald_reloc_scan::nopie_weak_words(layout.arch, layout.lld),
        ) else {
            continue;
        };
        if bald_reloc::base_relative_site(
            object,
            resolution,
            layout.global_flags,
            target,
            (layout.arch, layout.lld.then_some(layout.iplt)),
            (relocation.rtype(), relocation.r_addend),
        ) {
            continue;
        }
        let name = &output_section.name;
        let r_offset = layout.deletions.remap(
            InputSectionId::new(FileId::from_usize_unchecked(file_index), site.section()),
            relocation.r_offset,
        );
        let r_offset = legacy::offset(object, section_index, name, r_offset)?;
        symbolic.push((
            output_section.addr + placement.offset + r_offset,
            global_index.get(),
            symbolic_type(layout.arch, relocation.rtype()),
            relocation.r_addend,
        ));
    }
    Ok(symbolic)
}

fn collect_non_pie_symbolic(
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
) -> Result<Vec<Symbolic>> {
    let runs = files
        .par_iter()
        .enumerate()
        .map(|(file_index, object)| {
            non_pie_file_symbolic(file_index, object, resolution, layout, dynamic)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    Ok(bald_parallel_write::par_flatten(runs))
}

/// Copy layout's `.relr.dyn` entries into place.
pub fn write_relr(
    out: &mut [u8],
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    words: Option<&[u64]>,
) -> Result<()> {
    let Some(relr_sec) = dynamic.relr_dyn_sec else {
        return Ok(());
    };
    if layout.outsecs[relr_sec].is_nobits() {
        return Ok(());
    }
    let Some(words) = words else {
        bail!("internal error: layout did not encode .relr.dyn");
    };
    // Entries are machine words: four bytes in an ELFCLASS32 image.
    let size = layout.arch.word_size();
    let section = &layout.outsecs[relr_sec];
    let (need, have) = (words.len() as u64 * size, section.size);
    if need > have {
        bail!("internal error: .relr.dyn needs {need:#x} bytes but has {have:#x}");
    }
    // Layout only grows it: pad, as lld does, with words relocating nothing.
    let filler = std::iter::repeat_n(&1, ((have - need) / size) as usize);
    let (size, mut offset) = (size as usize, section.offset.get() as usize);
    for &word in words.iter().chain(filler) {
        out[offset..offset + size].copy_from_slice(&word.to_le_bytes()[..size]);
        offset += size;
    }
    Ok(())
}

/// Authentication records are outside the ordinary RELACOUNT prefix.
#[cold]
#[expect(
    clippy::too_many_arguments,
    reason = "cold authentication phase uses the shared relocation view"
)]
fn write_auth_data<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
    sites: &bald_layout_types::AuthDataSites,
    offset: &mut usize,
    ifuncs: bool,
) -> Result<()> {
    bald_pauth_data::View {
        ifuncs: (layout.iplt, layout.iplt_resolvers),
        binding: bald_pauth_data::Binding {
            files,
            resolution,
            global_flags: layout.global_flags,
            preemptible: dynamic.preemptible,
        },
        outsecs: layout.outsecs,
        placements: layout.placements,
        values: layout.values,
        merge: layout.merge,
        deletions: layout.deletions,
    }
    .visit(sites, |record| {
        if matches!(record.kind, bald_pauth_data::Kind::Ifunc(_)) != ifuncs
            || dynamic.auth_relr && record.packable()
        {
            return Ok(());
        }
        if let Some(relocation) = record.relocation(dynamic.dynsym_map)? {
            layout.put(out, offset, relocation)?;
        }
        Ok(())
    })
}
