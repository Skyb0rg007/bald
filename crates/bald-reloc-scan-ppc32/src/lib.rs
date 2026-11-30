//! 32-bit PowerPC relocation scan: what each relocation needs from the link
//! — a GOT slot, a PLT entry, a dynamic relocation — and a refusal, by name,
//! for every type the writer does not carry out. The classification follows
//! mold's `arch-ppc32.cc`, which relaxes no TLS access, and neither does
//! this: a general-dynamic sequence keeps its `__tls_get_addr` call, which
//! libc.a provides for static links too.
//!
//! `-fPIC` code keeps its addresses in a per-object `.got2` table of
//! `R_PPC_ADDR32` words, reached from r30; those are ordinary absolute data
//! here. `-fpic` code uses the GOT proper through `R_PPC_GOT16`.

use bald_got_types::GotEntry;
pub mod calls;
pub mod protected;

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_ppc32::R_PPC_REL16DX_HA;
use bald_elf_ppc32::{
    R_PPC_ADDR14, R_PPC_ADDR14_BRNTAKEN, R_PPC_ADDR14_BRTAKEN, R_PPC_ADDR16, R_PPC_ADDR16_HA, R_PPC_ADDR16_HI,
    R_PPC_ADDR16_LO, R_PPC_ADDR24, R_PPC_ADDR30, R_PPC_ADDR32, R_PPC_DTPMOD32, R_PPC_DTPREL16, R_PPC_DTPREL16_HA,
    R_PPC_DTPREL16_HI, R_PPC_DTPREL16_LO, R_PPC_DTPREL32, R_PPC_GOT_TLSGD16, R_PPC_GOT_TLSGD16_HA,
    R_PPC_GOT_TLSGD16_HI, R_PPC_GOT_TLSGD16_LO, R_PPC_GOT_TLSLD16, R_PPC_GOT_TLSLD16_HA, R_PPC_GOT_TLSLD16_HI,
    R_PPC_GOT_TLSLD16_LO, R_PPC_GOT_TPREL16, R_PPC_GOT_TPREL16_HA, R_PPC_GOT_TPREL16_HI, R_PPC_GOT_TPREL16_LO,
    R_PPC_GOT16, R_PPC_GOT16_HA, R_PPC_GOT16_HI, R_PPC_GOT16_LO, R_PPC_LOCAL24PC, R_PPC_NONE, R_PPC_PLT16_HA,
    R_PPC_PLT16_HI, R_PPC_PLT16_LO, R_PPC_PLT32, R_PPC_PLTCALL, R_PPC_PLTREL24, R_PPC_PLTREL32, R_PPC_PLTSEQ,
    R_PPC_REL14, R_PPC_REL14_BRNTAKEN, R_PPC_REL14_BRTAKEN, R_PPC_REL16, R_PPC_REL16_HA, R_PPC_REL16_HI,
    R_PPC_REL16_LO, R_PPC_REL24, R_PPC_REL32, R_PPC_TLS, R_PPC_TLSGD, R_PPC_TLSLD, R_PPC_TPREL16, R_PPC_TPREL16_HA,
    R_PPC_TPREL16_HI, R_PPC_TPREL16_LO, R_PPC_TPREL32, R_PPC_UADDR16, R_PPC_UADDR32, rtype_name,
};
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_UNDEFINED_WEAK, ScanContext, ScanResult, pic_error};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};

/// A relocation's name for diagnostics.
pub fn name(rtype: u32) -> String {
    rtype_name(rtype).map_or_else(|| format!("R_PPC_<{rtype}>"), str::to_owned)
}

/// Scan one file's allocated relocations. `pie` matters only to refuse
/// absolute fields no dynamic relocation can fix up.
pub fn scan_file_ppc32(
    context: &ScanContext<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let pic = context.x86.pie || context.inputs.common.shared;
    let dynamic_weak = context.x86.publish_weak;
    let mut result = scan_file(&mut Ppc32 { pic, dynamic_weak }, &context.inputs.common, file_idx, obj, placements)?;
    if let Some(dsos) = context.inputs.ifunc_dsos {
        add_ifunc_plt_demands(&mut result, dsos, context.inputs.common.resolution, file_idx, obj)?;
    }
    Ok(result)
}

/// A symbolic word with an addend would call resolver + addend in glibc.
#[cold]
#[inline(never)]
fn add_ifunc_plt_demands(
    result: &mut ScanResult,
    dsos: &[bald_dynamic::SharedObject<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    file: FileId,
    obj: &ObjectFile<'_>,
) -> Result<()> {
    for &site in &result.absolute_sites {
        let section = site.section().index();
        if obj.sections[section].sh_flags & bald_elf_types::SHF_WRITE != 0 {
            continue;
        }
        let rela = obj.relas_for(section)?.at(site.relocation().index());
        if rela.rtype() != R_PPC_UADDR32 || rela.r_addend == 0 {
            continue;
        }
        let Some(index) = (rela.sym() as usize).checked_sub(obj.first_global) else {
            continue;
        };
        let global = resolution.file_globals[file.index()][index];
        let symbol = &resolution.globals[global.index()];
        if matches!(symbol.def, bald_resolve_types::Definition::Dynamic { source, .. }
            if source.dso().and_then(|id| dsos.get(id.index()))
                .filter(|dso| dso.has_ifunc_definitions)
                .and_then(|dso| dso.definition(symbol.name()))
                .is_some_and(|entry| entry.sym_type == bald_elf_types::STT_GNU_IFUNC))
        {
            result.imports.push((global, ImportKind::Direct));
        }
    }
    Ok(())
}

/// Debug sections resolve to link-time values only; the writer refuses
/// anything there but absolute and DTP-relative words, so the scan leaves
/// them alone.
struct Ppc32 {
    pic: bool,
    dynamic_weak: bool,
}

impl RelocScan for Ppc32 {
    type Class = u32;
    type Section<'a> = ();

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &Relocations<'_>) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify<const IFUNCS: bool>(&self, _: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        Ok((!matches!(rtype, R_PPC_NONE | R_PPC_TLS | R_PPC_TLSGD | R_PPC_TLSLD | R_PPC_PLTSEQ | R_PPC_PLTCALL))
            .then_some(rtype))
    }

    /// The pointer-sized word (`.got2` entries, data): base-relative in a
    /// PIC image, symbolic against an import or a preemptible export.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        matches!(rtype, R_PPC_ADDR32 | R_PPC_UADDR32)
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        let obj = s.cx.obj;
        match rtype {
            // In a position-dependent executable's read-only data, which
            // no dynamic relocation may write, an import's address is its
            // canonical PLT entry or its copy, as in GNU ld and mold.
            R_PPC_ADDR32 | R_PPC_UADDR32 => {
                if !self.pic
                    && !self.dynamic_weak
                    && !s.cx.common.lld
                    && s.flags() & GF_UNDEFINED_WEAK != 0
                    && obj.sections[s.shndx].sh_flags & bald_elf_types::SHF_WRITE == 0
                    && let Some(global) = s.interposable()
                {
                    out.import(global, ImportKind::WeakCodeZero);
                }
                if !self.pic && !s.cx.common.lld && protected::imported(s.flags()) {
                    // The scan loop has already recorded this absolute site;
                    // `loader_word` would record it again, writing two records.
                    let global = s.dso().expect("protected dynamic data");
                    out.import(global, ImportKind::AbsRef);
                    out.import(global, ImportKind::TextWord);
                } else if self.pic || s.cx.common.notext_words {
                    out.absolute_word(s);
                } else {
                    out.absolute_word_or_canonical(s);
                }
            }
            // Halves of an address and absolute branches.
            R_PPC_ADDR16
            | R_PPC_ADDR16_LO
            | R_PPC_ADDR16_HI
            | R_PPC_ADDR16_HA
            | R_PPC_UADDR16
            | R_PPC_ADDR14
            | R_PPC_ADDR14_BRTAKEN
            | R_PPC_ADDR14_BRNTAKEN
            | R_PPC_ADDR24 => {
                if !self.pic
                    && !s.cx.common.lld
                    && s.flags() & GF_UNDEFINED_WEAK != 0
                    && matches!(
                        rtype,
                        R_PPC_ADDR16 | R_PPC_ADDR16_LO | R_PPC_ADDR16_HI | R_PPC_ADDR16_HA | R_PPC_UADDR16
                    )
                {
                    if let Some(global) = s.interposable() {
                        if self.dynamic_weak || obj.sections[s.shndx].sh_flags & bald_elf_types::SHF_WRITE != 0 {
                            out.loader_word(s, global);
                        } else {
                            // GNU binds every reference locally when an undefined
                            // weak has an absolute reference in read-only code.
                            out.import(global, ImportKind::WeakCodeZero);
                        }
                    }
                } else if !self.pic
                    && !s.cx.common.lld
                    && protected::imported(s.flags())
                    && matches!(rtype, R_PPC_ADDR16_HA | R_PPC_ADDR16_LO)
                {
                    anyhow::ensure!(
                        obj.sections[s.shndx].sh_flags & bald_elf_types::SHF_EXECINSTR != 0,
                        "unsupported protected PPC32 address sequence"
                    );
                    out.got_address(s);
                } else if let Some(global) =
                    s.dso().filter(|&global| bald_reloc_scan::nocopy_object_word(s.cx.common, global))
                {
                    out.loader_word(s, global);
                    out.import(global, ImportKind::TextWord);
                } else {
                    out.absolute_field(s, self.pic, name)?;
                }
            }
            // ADDR30 is (S + A - P) >> 2: PC-relative, like REL32.
            R_PPC_REL14 | R_PPC_REL14_BRTAKEN | R_PPC_REL14_BRNTAKEN | R_PPC_REL16 | R_PPC_REL16_LO
            | R_PPC_REL16_HI | R_PPC_REL16_HA | R_PPC_REL16DX_HA | R_PPC_REL32 | R_PPC_ADDR30 => {
                if rtype == R_PPC_REL32 && self.pic && !shared && !s.cx.common.lld && s.flags() & GF_UNDEFINED_WEAK != 0
                {
                    if let Some(global) = s.interposable() {
                        out.loader_word(s, global);
                    }
                } else if let Some(global) = s.pc_relative_dso(name)? {
                    if matches!(s.rtype(), R_PPC_REL14 | R_PPC_REL14_BRTAKEN | R_PPC_REL14_BRNTAKEN) {
                        out.import(global, ImportKind::PltCall);
                    } else {
                        out.address_import(global);
                    }
                }
            }
            // Calls: through the PLT to an import, or to an export of this
            // library the loader may interpose. The PLTREL24 addend (r30's
            // offset into `.got2`) is not needed: bald's PLT entries find
            // their slots themselves.
            R_PPC_REL24 | R_PPC_PLTREL24 | R_PPC_PLTREL32 => {
                if s.cx.common.lld {
                    s.not_absolute(name)?;
                }
                let relaxed = s.cx.common.lld
                    && !shared
                    && gd_marker(s.relas, s.index).is_some_and(|marker| {
                        s.cx.with_flag(s.cx.global(marker.sym() as usize), bald_reloc_scan::GF_INTERPOSABLE).is_none()
                    });
                if !relaxed {
                    out.call(s);
                }
            }
            // `bl x@local` binds to this module's definition.
            // `-mbss-plt` PIC code finds the GOT by calling a `blrl` the
            // linker puts at `_GLOBAL_OFFSET_TABLE_ - 4`, in an
            // executable `.got`; bald, like mold, writes the secure PLT.
            R_PPC_LOCAL24PC if obj.sym_name(&obj.symbols[s.si()]) == b"_GLOBAL_OFFSET_TABLE_" => {
                return Err(bald_error::unsupported(format!(
                    "{}: R_PPC_LOCAL24PC against `_GLOBAL_OFFSET_TABLE_` (code compiled \
                     with -mbss-plt) is not supported; bald writes only the secure PLT, \
                     so recompile with -msecure-plt",
                    obj.name
                )));
            }
            R_PPC_LOCAL24PC => out.import_if(s.dso(), ImportKind::Direct),
            // A GOT slot holding the address; mold resolves the inline-PLT
            // forms (`-mlongcall`, relative to r30) to the same slot.
            R_PPC_GOT16 | R_PPC_GOT16_LO | R_PPC_GOT16_HI | R_PPC_GOT16_HA | R_PPC_PLT16_LO | R_PPC_PLT16_HI
            | R_PPC_PLT16_HA | R_PPC_PLT32 => out.got_address(s),
            R_PPC_GOT_TLSGD16 | R_PPC_GOT_TPREL16 if s.cx.common.lld && !shared && s.interposable().is_none() => {}
            R_PPC_GOT_TLSGD16 | R_PPC_GOT_TLSGD16_LO | R_PPC_GOT_TLSGD16_HI | R_PPC_GOT_TLSGD16_HA => out.tls_index(s),
            R_PPC_GOT_TLSLD16 | R_PPC_GOT_TLSLD16_LO | R_PPC_GOT_TLSLD16_HI | R_PPC_GOT_TLSLD16_HA => {
                out.got.push(GotEntry::TlsLdIndex)
            }
            R_PPC_GOT_TPREL16 | R_PPC_GOT_TPREL16_LO | R_PPC_GOT_TPREL16_HI | R_PPC_GOT_TPREL16_HA => out.tp_offset(s),
            R_PPC_TPREL16 | R_PPC_TPREL16_LO | R_PPC_TPREL16_HI | R_PPC_TPREL16_HA if shared => {
                return Err(pic_error(name, obj, rtype, s.si(), "cannot be used in a shared library"));
            }
            R_PPC_TPREL16 | R_PPC_TPREL16_LO | R_PPC_TPREL16_HI | R_PPC_TPREL16_HA => s.local_exec(name)?,
            R_PPC_DTPREL16 | R_PPC_DTPREL16_LO | R_PPC_DTPREL16_HI | R_PPC_DTPREL16_HA => {}
            R_PPC_DTPREL32 if s.cx.common.lld => {
                s.module_tls_offset(|| name(rtype))?;
            }
            R_PPC_DTPREL32 => {
                if let Some(global) = s.interposable() {
                    out.loader_word(s, global);
                }
            }
            R_PPC_TPREL32 if !s.cx.common.lld => {
                if let Some(global) = s.interposable() {
                    out.loader_word(s, global);
                } else if shared {
                    out.absolute.push(bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index));
                }
            }
            // Words an executable fills itself, as GNU ld does: lld has no
            // such relocations.
            R_PPC_DTPMOD32 if !shared && !s.cx.common.lld => {
                if s.interposable().is_some() && s.flags() & bald_reloc_scan::GF_UNDEFINED_WEAK == 0 {
                    return Err(pic_error(
                        name,
                        obj,
                        rtype,
                        s.si(),
                        "cannot reach a thread-local another module defines",
                    ));
                }
            }
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not supported for ppc32",
                    obj.name,
                    name(other)
                )));
            }
        }
        Ok(0)
    }

    /// Non-PIC code's CIEs name their personality routine by absolute
    /// address (`R_PPC_ADDR32`), not through a `DW.ref` word: an imported
    /// one needs a canonical PLT entry to be that address.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, name, |rtype| match rtype {
            R_PPC_ADDR32 | R_PPC_UADDR32 => EhField::Absolute,
            R_PPC_REL32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}

/// A GD call marker and its branch relocation share an offset and are
/// adjacent in the input. Inspect only those neighbors, never rescan a
/// section for each branch.
pub fn gd_marker(relas: &Relocations<'_>, index: usize) -> Option<Rela> {
    let offset = relas.at(index).r_offset;
    [index.checked_sub(1), index.checked_add(1)]
        .into_iter()
        .flatten()
        .filter(|&i| i < relas.len())
        .map(|i| relas.at(i))
        .find(|r| r.r_offset == offset && r.rtype() == R_PPC_TLSGD)
}
