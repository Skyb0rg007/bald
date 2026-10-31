use anyhow::Result;

use bald_elf_abi::{Dyn, Dyn32, Sym};
use bald_elf_ppc32::DT_PPC_GOT;
use bald_elf_types::{
    Arch, DF_TEXTREL, DT_ANDROID_RELR, DT_ANDROID_RELRENT, DT_ANDROID_RELRSZ, DT_AUDIT,
    DT_AUXILIARY, DT_DEBUG, DT_DEPAUDIT, DT_FILTER, DT_FINI, DT_FINI_ARRAY, DT_FINI_ARRAYSZ,
    DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_HASH, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL,
    DT_NEEDED, DT_NULL, DT_PLTGOT, DT_PLTREL, DT_PLTRELSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ,
    DT_REL, DT_RELA, DT_RELACOUNT, DT_RELAENT, DT_RELASZ, DT_RELCOUNT, DT_RELENT, DT_RELR,
    DT_RELRENT, DT_RELRSZ, DT_RELSZ, DT_RUNPATH, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMENT,
    DT_SYMTAB, DT_TEXTREL, DT_VERDEF, DT_VERDEFNUM, DT_VERNEED, DT_VERNEEDNUM, DT_VERSYM,
};
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::DynStringOffset;
use bald_resolve_types::Resolution;

#[derive(Clone, Copy)]
pub struct TableSections {
    pub dynsym: OutputSectionId,
    pub dynstr: OutputSectionId,
    pub hash: Option<OutputSectionId>,
    pub gnu_hash: Option<OutputSectionId>,
    pub init_array: Option<OutputSectionId>,
    pub fini_array: Option<OutputSectionId>,
    pub preinit_array: Option<OutputSectionId>,
    pub rela_dyn: Option<OutputSectionId>,
    pub relr_dyn: Option<OutputSectionId>,
    pub auth_relr_dyn: Option<OutputSectionId>,
    pub rela_plt: Option<OutputSectionId>,
    pub got_plt: Option<OutputSectionId>,
    /// The PLT code, for ppc64's DT_PPC64_GLINK.
    pub plt: Option<OutputSectionId>,
    pub gnu_version: Option<OutputSectionId>,
    pub gnu_version_r: Option<OutputSectionId>,
    pub gnu_version_d: Option<OutputSectionId>,
    pub dynamic: OutputSectionId,
}

#[derive(Clone, Copy)]
pub struct LoaderNames<'a> {
    pub lld: bool,
    pub needed: &'a [DynStringOffset],
    pub soname: Option<DynStringOffset>,
    pub runpath: Option<DynStringOffset>,
    pub legacy_rpath: bool,
    pub filters: &'a [DynStringOffset],
    pub auxiliaries: &'a [DynStringOffset],
    pub audit: Option<DynStringOffset>,
    pub depaudit: Option<DynStringOffset>,
}

#[derive(Clone, Copy)]
pub struct Lifecycle {
    pub init_symbol: Option<GlobalId>,
    pub fini_symbol: Option<GlobalId>,
}

#[derive(Clone, Copy)]
pub struct TableLayout<'a> {
    pub sparc_registers: &'a [(DynamicSymbolId, Sym)],
    pub sections: TableSections,
    pub names: LoaderNames<'a>,
    pub lifecycle: Lifecycle,
    pub dynstr_len: usize,
    pub relacount: u64,
    pub packed_size: Option<u64>,
    pub relocation_range: Option<(u64, u64)>,
    pub verneed_count: usize,
    pub verdef_count: usize,
    pub dt_flags: u64,
    pub dt_flags_1: u64,
    pub gnu_flags_1: u64,
    pub dyn_count: u64,
    /// `DT_PPC64_OPT`'s `PPC64_OPT_MULTI_TOC` (see `DynamicMetadata`).
    pub ppc64_multi_toc: bool,
    /// `-z mark-plt`: x86-64's DT_X86_64_PLT, PLTSZ and PLTENT.
    pub mark_plt: bool,
    pub variant_cc: bool,
    /// The AArch64 PLT's landing pads and pointer authentication, announced
    /// by `DT_AARCH64_BTI_PLT` and `DT_AARCH64_PAC_PLT` as GNU ld and lld do.
    pub plt_protection: (bool, bool),
    /// `-z memtag-mode=`: the DT_AARCH64_MEMTAG_* values, as LLD 23 writes them.
    pub memtag: Option<[bool; 3]>,
}

#[inline]
fn push(entries: &mut Vec<Dyn>, tag: i64, value: u64) {
    entries.push(Dyn {
        d_tag: tag,
        d_val: value,
    });
}

pub fn write(
    out: &mut [u8],
    resolution: &Resolution,
    arch: Arch,
    outsecs: &[OutputSection],
    shared: bool,
    android_relr_tags: bool,
    layout: TableLayout<'_>,
) -> Result<()> {
    let section = |index: OutputSectionId| &outsecs[index];
    if section(layout.sections.dynamic).is_nobits() {
        return Ok(());
    }
    // i386 is the one REL target; RV32 is ELFCLASS32 and RELA.
    let rel = !arch.uses_rela();
    let mut entries = Vec::with_capacity(layout.dyn_count as usize);
    for &offset in layout.names.needed {
        push(&mut entries, DT_NEEDED, u64::from(offset.get()));
    }
    if let Some(offset) = layout.names.soname {
        push(&mut entries, DT_SONAME, u64::from(offset.get()));
    }
    if let Some(offset) = layout.names.runpath {
        push(
            &mut entries,
            if layout.names.legacy_rpath {
                bald_elf_types::DT_RPATH
            } else {
                DT_RUNPATH
            },
            u64::from(offset.get()),
        );
    }
    // Filter before auxiliary, the order ld writes them in.
    for &offset in layout.names.filters {
        push(&mut entries, DT_FILTER, u64::from(offset.get()));
    }
    for &offset in layout.names.auxiliaries {
        push(&mut entries, DT_AUXILIARY, u64::from(offset.get()));
    }
    if let Some(offset) = layout.names.audit {
        push(&mut entries, DT_AUDIT, u64::from(offset.get()));
    }
    if let Some(offset) = layout.names.depaudit {
        push(&mut entries, DT_DEPAUDIT, u64::from(offset.get()));
    }
    if section(layout.sections.dynsym).flags & bald_elf_types::SHF_ALLOC != 0 {
        push(
            &mut entries,
            DT_SYMTAB,
            section(layout.sections.dynsym).addr,
        );
        push(
            &mut entries,
            DT_SYMENT,
            bald_layout_placement::sym_size(arch),
        );
    }
    if section(layout.sections.dynstr).flags & bald_elf_types::SHF_ALLOC != 0 {
        push(
            &mut entries,
            DT_STRTAB,
            section(layout.sections.dynstr).addr,
        );
        push(&mut entries, DT_STRSZ, layout.dynstr_len as u64);
    }
    if let Some(hash_sec) = layout.sections.hash {
        push(&mut entries, DT_HASH, section(hash_sec).addr);
    }
    if let Some(hash_sec) = layout.sections.gnu_hash {
        push(&mut entries, DT_GNU_HASH, section(hash_sec).addr);
    }
    // `-z rodynamic` leaves `.dynamic` read-only, and a debugger cannot fill
    // in a slot it cannot write.
    if !shared && section(layout.sections.dynamic).flags & bald_elf_types::SHF_WRITE != 0 {
        push(&mut entries, DT_DEBUG, 0);
    }
    if layout.relacount > 0 && layout.packed_size.is_none() && layout.sections.rela_dyn.is_some() {
        push(
            &mut entries,
            if rel { DT_RELCOUNT } else { DT_RELACOUNT },
            layout.relacount,
        );
    }
    if let Some(id) = layout.lifecycle.init_symbol {
        push(
            &mut entries,
            DT_INIT,
            resolution.globals[id.index()].value.resolved_value(),
        );
    }
    if let Some(id) = layout.lifecycle.fini_symbol {
        push(
            &mut entries,
            DT_FINI,
            resolution.globals[id.index()].value.resolved_value(),
        );
    }
    if let Some(section_index) = layout.sections.preinit_array {
        push(&mut entries, DT_PREINIT_ARRAY, section(section_index).addr);
        push(
            &mut entries,
            DT_PREINIT_ARRAYSZ,
            section(section_index).size,
        );
    }
    if let Some(section_index) = layout.sections.init_array {
        push(&mut entries, DT_INIT_ARRAY, section(section_index).addr);
        push(&mut entries, DT_INIT_ARRAYSZ, section(section_index).size);
    }
    if let Some(section_index) = layout.sections.fini_array {
        push(&mut entries, DT_FINI_ARRAY, section(section_index).addr);
        push(&mut entries, DT_FINI_ARRAYSZ, section(section_index).size);
    }
    let relocation_range = layout.relocation_range.or_else(|| {
        layout.sections.rela_dyn.map(|id| {
            let pool = section(id);
            // Payload records have their own size even in mixed script hosts.
            // LLD advertises the shared output's PLT tail in DT_RELASZ;
            // loaders subtract that overlap before processing ordinary RELA.
            let plt_tail = layout
                .sections
                .rela_plt
                .map(section)
                .filter(|plt| {
                    layout.names.lld
                        && plt.addr == pool.addr + pool.size
                        && outsecs.iter().any(|host| {
                            host.script_index().is_some()
                                && host.addr == pool.addr
                                && host.size == pool.size + plt.size
                        })
                })
                .map_or(0, |plt| plt.size);
            (pool.addr, pool.size + plt_tail)
        })
    });
    if let Some((relocation_address, relocation_size)) =
        relocation_range.filter(|range| layout.relocation_range.is_none() || range.1 != 0)
    {
        let (tag, size_tag, entry_tag) = if layout.packed_size.is_some() {
            if rel {
                (
                    bald_android_relocs::DT_REL,
                    bald_android_relocs::DT_RELSZ,
                    DT_RELENT,
                )
            } else {
                (
                    bald_android_relocs::DT_RELA,
                    bald_android_relocs::DT_RELASZ,
                    DT_RELAENT,
                )
            }
        } else if rel {
            (DT_REL, DT_RELSZ, DT_RELENT)
        } else {
            (DT_RELA, DT_RELASZ, DT_RELAENT)
        };
        let entry_size = arch.reloc_entry_size();
        push(&mut entries, tag, relocation_address);
        push(
            &mut entries,
            size_tag,
            layout.packed_size.unwrap_or(relocation_size),
        );
        if layout.packed_size.is_none() {
            push(&mut entries, entry_tag, entry_size);
        }
    }
    if let Some(relr_dyn_sec) = layout.sections.relr_dyn {
        let (tag, size_tag, entry_tag) = if android_relr_tags {
            (DT_ANDROID_RELR, DT_ANDROID_RELRSZ, DT_ANDROID_RELRENT)
        } else {
            (DT_RELR, DT_RELRSZ, DT_RELRENT)
        };
        push(&mut entries, tag, section(relr_dyn_sec).addr);
        push(&mut entries, size_tag, section(relr_dyn_sec).size);
        push(&mut entries, entry_tag, arch.word_size());
    }
    if let Some(id) = layout.sections.auth_relr_dyn {
        push(
            &mut entries,
            bald_aarch64_pauth::DT_AARCH64_AUTH_RELR,
            section(id).addr,
        );
        push(
            &mut entries,
            bald_aarch64_pauth::DT_AARCH64_AUTH_RELRSZ,
            section(id).size,
        );
        push(&mut entries, bald_aarch64_pauth::DT_AARCH64_AUTH_RELRENT, 8);
    }
    if let (Some(rela_plt_sec), Some(got_plt_sec)) =
        (layout.sections.rela_plt, layout.sections.got_plt)
    {
        push(&mut entries, DT_JMPREL, section(rela_plt_sec).addr);
        push(&mut entries, DT_PLTRELSZ, section(rela_plt_sec).size);
        push(
            &mut entries,
            DT_PLTREL,
            if rel { DT_REL } else { DT_RELA } as u64,
        );
        if arch == Arch::Ppc32 {
            // ppc32's DT_PLTGOT names the first slot, which glibc rebases;
            // DT_PPC_GOT the three words before it.
            push(&mut entries, DT_PLTGOT, section(got_plt_sec).addr + 12);
            push(&mut entries, DT_PPC_GOT, section(got_plt_sec).addr);
        } else {
            push(&mut entries, DT_PLTGOT, section(got_plt_sec).addr);
        }
        if layout.mark_plt
            && arch == Arch::X86_64
            && let Some(plt) = layout.sections.plt
        {
            // The PLT the loader may rewrite into direct branches, as GNU
            // ld marks it (DT_LOPROC + 0, 1 and 3).
            push(&mut entries, 0x7000_0000, section(plt).addr);
            push(&mut entries, 0x7000_0001, section(plt).size);
            push(&mut entries, 0x7000_0003, 16);
        }
        if arch.is_ppc64()
            && let Some(plt) = layout.sections.plt
        {
            push(
                &mut entries,
                bald_elf_ppc64::DT_PPC64_GLINK,
                bald_elf_ppc64::dt_glink(section(plt).addr),
            );
            // ELFv1 has no PLT optimizations to announce; GNU ld and mold
            // write no DT_PPC64_OPT there.
            if matches!(arch, Arch::Ppc64 | Arch::Ppc64Be) {
                let opt = u64::from(layout.ppc64_multi_toc) * bald_elf_ppc64::PPC64_OPT_MULTI_TOC;
                push(&mut entries, bald_elf_ppc64::DT_PPC64_OPT, opt);
            }
        }
        if arch.is_aarch64() {
            let (pads, pac) = layout.plt_protection;
            if pads {
                push(&mut entries, bald_aarch64_encoding::DT_AARCH64_BTI_PLT, 0);
            }
            if pac {
                push(&mut entries, bald_aarch64_encoding::DT_AARCH64_PAC_PLT, 0);
            }
        }
    }
    for (tag, value) in (bald_args_elf_formats::DT_AARCH64_MEMTAG.into_iter())
        .zip(layout.memtag.into_iter().flatten())
    {
        push(&mut entries, tag, u64::from(value));
    }
    if let Some(version_sec) = layout.sections.gnu_version {
        push(&mut entries, DT_VERSYM, section(version_sec).addr);
    }
    if let Some(version_sec) = layout.sections.gnu_version_r {
        push(&mut entries, DT_VERNEED, section(version_sec).addr);
        push(&mut entries, DT_VERNEEDNUM, layout.verneed_count as u64);
    }
    if let Some(version_sec) = layout.sections.gnu_version_d {
        push(&mut entries, DT_VERDEF, section(version_sec).addr);
        push(&mut entries, DT_VERDEFNUM, layout.verdef_count as u64);
    }
    if layout.dt_flags & DF_TEXTREL != 0 {
        push(&mut entries, DT_TEXTREL, 0);
    }
    let mut flags = layout.dt_flags;
    if !layout.names.lld && flags & bald_elf_types::DF_SYMBOLIC != 0 {
        push(&mut entries, bald_elf_types::DT_SYMBOLIC, 0);
        if layout.names.legacy_rpath {
            flags &= !bald_elf_types::DF_SYMBOLIC;
        }
    }
    if !layout.names.lld && layout.names.legacy_rpath && flags & bald_elf_types::DF_BIND_NOW != 0 {
        push(&mut entries, bald_elf_types::DT_BIND_NOW, 0);
        flags &= !bald_elf_types::DF_BIND_NOW;
    }
    if flags != 0 {
        push(&mut entries, DT_FLAGS, flags);
    }
    if layout.gnu_flags_1 != 0 {
        // DT_GNU_FLAGS_1, written by GNU ld just before DT_FLAGS_1.
        push(&mut entries, 0x6fff_fdf4, layout.gnu_flags_1);
    }
    if layout.dt_flags_1 != 0 {
        push(&mut entries, DT_FLAGS_1, layout.dt_flags_1);
    }
    if layout.variant_cc {
        let tag = if arch.is_aarch64() {
            0x7000_0005
        } else {
            0x7000_0001
        };
        push(&mut entries, tag, 0);
    }
    for (index, _) in layout.sparc_registers {
        push(&mut entries, 0x7000_0001, u64::from(index.get())); // DT_SPARC_REGISTER
    }
    push(&mut entries, DT_NULL, 0);
    while (entries.len() as u64) < layout.dyn_count {
        push(&mut entries, DT_NULL, 0);
    }
    if entries.len() as u64 != layout.dyn_count {
        return Err(bald_error::internal(
            "internal error: .dynamic size mismatch",
        ));
    }
    let dynamic_section = section(layout.sections.dynamic);
    let narrowed_entries: Vec<Dyn32>;
    let bytes: &[u8] = if arch.is_32bit() {
        narrowed_entries = entries
            .iter()
            .map(Dyn32::try_from)
            .collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed_entries)
    } else {
        bytemuck::cast_slice(&entries)
    };
    let start = dynamic_section.offset.get() as usize;
    let end = start
        .checked_add(bytes.len())
        .ok_or_else(|| bald_error::invalid_invocation(".dynamic output range overflows usize"))?;
    out.get_mut(start..end)
        .ok_or_else(|| bald_error::invalid_invocation(".dynamic output section has no contents"))?
        .copy_from_slice(bytes);
    Ok(())
}
