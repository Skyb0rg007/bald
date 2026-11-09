//! The link-state half of applying an i386 relocation: which GOT slot it
//! names, whether a word is the loader's to fill, whether a call routes
//! through a PLT entry. The answers repeat the scan's
//! (`bald-reloc-scan-i386`), from the same predicates.

use anyhow::Result;
use bald_elf_types::{
    R_386_32, R_386_GOT32, R_386_GOT32X, R_386_PC32, R_386_PLT32, R_386_SIZE32, R_386_TLS_GD, R_386_TLS_GD_32,
    R_386_TLS_GOTDESC, R_386_TLS_GOTIE, R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32, SHF_ALLOC,
};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{InputSymbolId, SymbolId};

use bald_output_apply_types::site::Site;
use bald_reloc::irelative_site;

use crate::{ApplyInput, apply};

/// Apply one i386 relocation. Inlined into the shared loop's i386
/// instantiation, which runs it for every relocation of an i386 link.
#[inline(always)]
pub fn apply_site(dst: &mut [u8], site: Site<'_, '_>, err: &dyn Fn(&str) -> anyhow::Error) -> Result<()> {
    let Site { job, obj, resolution, layout, rela, .. } = site;
    let rtype = rela.rtype();
    let offset = rela.r_offset as usize;
    let target = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    let slot_of = |entry| layout.got_slot(obj, resolution, target, entry);
    // In a PIC image a word or slot naming this image's own IFUNC takes the
    // resolver's answer (R_386_IRELATIVE), the canonical stub being no use
    // to a caller in another module; a GOT load reuses the `.igot` slot.
    let ifunc = match rtype {
        R_386_GOT32 | R_386_GOT32X
            if !layout.lld
                && (layout.pie || layout.shared)
                && obj.sections[job.section.section().index()].sh_flags & SHF_ALLOC != 0 =>
        {
            let global = (target.sym.index() >= obj.first_global)
                .then(|| resolution.file_globals[job.section.file().index()][target.sym.index() - obj.first_global]);
            bald_reloc_scan::ifunc_target(obj, layout.global_flags, global, target)
        }
        R_386_32 | R_386_GOT32 | R_386_GOT32X if layout.pie => {
            irelative_site(obj, resolution, (layout.global_flags, Some(layout.iplt)), target)
        }
        _ => None,
    }
    .map(|ifunc| ifunc_slot(&site, ifunc))
    .transpose()?;
    let imported = || layout.tls_loader_bound(obj, resolution, target);
    let relax_desc = !layout.shared
        || !layout.lld
            && matches!(rtype, R_386_TLS_GOTDESC | bald_elf_types::R_386_TLS_DESC_CALL)
            && layout.got.get(&GotEntry::TpOff(bald_reloc::got_target(obj, resolution, target)?)).is_some();
    let form = if matches!(rtype, R_386_GOT32 | R_386_GOT32X)
        && !layout.lld
        && !target
            .sym
            .index()
            .checked_sub(obj.first_global)
            .and_then(|index| resolution.file_globals[target.file.index()].get(index))
            .is_some_and(|global| {
                layout.global_flags[global.index()] & (bald_reloc_scan::GF_INTERPOSABLE | bald_reloc_scan::GF_RELAXABLE)
                    == bald_reloc_scan::GF_INTERPOSABLE
            })
        && ifunc.is_none()
        && obj.sections[job.section.section().index()].sh_flags & SHF_ALLOC != 0
    {
        bald_elf_i386::got32_use(
            dst,
            rela.r_offset,
            (layout.pie || layout.shared)
                && bald_reloc::base_relative_target_cached(obj, resolution, layout.global_flags, target),
            rtype,
            rela.r_addend,
        )
    } else {
        bald_elf_i386::Got32Use::Slot
    };
    if form != bald_elf_i386::Got32Use::Slot {
        use bald_elf_i386::Got32Use;
        let target = site.symbol.wrapping_add(site.addend);
        let mut field = offset;
        let value = match form {
            Got32Use::Lea => {
                dst[offset - 2] = 0x8d;
                target.wrapping_sub(layout.got_base as i64)
            }
            Got32Use::Immediate => {
                let opcode = dst[offset - 2];
                let reg = (dst[offset - 1] >> 3) & 7;
                dst[offset - 2] = if opcode == 0x8b {
                    0xc7
                } else if opcode == 0x85 {
                    0xf7
                } else {
                    0x81
                };
                let group = if matches!(opcode, 0x8b | 0x85) { 0 } else { (opcode >> 3) & 7 };
                dst[offset - 1] = 0xc0 | (group << 3) | reg;
                target
            }
            Got32Use::Call if !layout.x86_call_nop.suffix => {
                dst[offset - 2] = layout.x86_call_nop.byte;
                dst[offset - 1] = 0xe8;
                target.wrapping_sub((job.addr + offset as u64 + 4) as i64)
            }
            Got32Use::Call | Got32Use::Jump => {
                dst[offset - 2] = if form == Got32Use::Call { 0xe8 } else { 0xe9 };
                field -= 1;
                dst[offset + 3] = if form == Got32Use::Call { layout.x86_call_nop.byte } else { 0x90 };
                target.wrapping_sub((job.addr + offset as u64 + 3) as i64)
            }
            Got32Use::Slot => unreachable!(),
        } as u32;
        dst.get_mut(field..field + 4)
            .ok_or_else(|| err("has out-of-bounds offset"))?
            .copy_from_slice(&value.to_le_bytes());
        return Ok(());
    }
    let tls_slot = |kind, policy| -> Result<u64> {
        let key = bald_reloc::got_target(obj, resolution, target)?;
        Ok(layout.got_addr.wrapping_add(layout.got.tls_offset(key, kind, site.addend, policy)?))
    };
    use bald_got_types::tls::Addend;
    // The GOT-relative forms name a slot allocated during the scan.
    let got_slot = match rtype {
        // A TLS descriptor, kept only in a library; an executable relaxes
        // it to initial-exec for an import, to local-exec (no slot) for its
        // own thread-local, as the scan decided.
        R_386_TLS_GOTDESC if !relax_desc => Some(tls_slot(GotEntry::TlsDesc, Addend::Address)?),
        R_386_TLS_GOTDESC if imported() || layout.shared && relax_desc => Some(tls_slot(
            GotEntry::TpOff,
            if rtype == R_386_TLS_GOTDESC {
                if layout.lld { Addend::Address } else { Addend::Ignore }
            } else {
                Addend::Reject
            },
        )?),
        R_386_GOT32 | R_386_GOT32X => Some(match ifunc {
            Some((slot, _)) => slot,
            None => slot_of(GotEntry::Addr)?,
        }),
        // An executable relaxes `@indntpoff` to local-exec for its own
        // thread-local, as the scan decided: no slot.
        R_386_TLS_IE | R_386_TLS_GOTIE | R_386_TLS_IE_32
            if !layout.shared
                && !imported()
                && (rtype != R_386_TLS_IE_32 || !layout.lld)
                && bald_elf_i386::ie_relaxable(dst, rela.r_offset, rtype) =>
        {
            None
        }
        // These relocations add an offset to the slot address, not to the
        // TLS variable inside that slot (including Go's stacked GOTPC).
        R_386_TLS_IE | R_386_TLS_GOTIE => {
            // REL consumes the current word, including a preceding GOTPC
            // relocation when Go stacks both records at one field.
            let word = dst.get(offset..offset + 4).ok_or_else(|| err("has out-of-bounds offset"))?;
            let addend = i64::from(i32::from_le_bytes(word.try_into().unwrap()));
            let key = bald_reloc::got_target(obj, resolution, target)?;
            Some(layout.got_addr.wrapping_add(layout.got.tls_offset(key, GotEntry::TpOff, addend, Addend::Address)?))
        }
        R_386_TLS_IE_32 => Some(tls_slot(GotEntry::NegTpOff, Addend::Reject)?),
        R_386_TLS_GD | R_386_TLS_GD_32 => Some(tls_slot(GotEntry::TlsIndex, Addend::Address)?),
        R_386_TLS_LDM | R_386_TLS_LDM_32 => {
            Some((layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?).wrapping_add_signed(site.addend))
        }
        _ => None,
    };
    // Only an LE rewrite carries a symbol offset. A GNU descriptor-to-IE
    // rewrite discards it; kept symbol-keyed IE slots refuse it.
    let local_ie = matches!(rtype, R_386_TLS_IE | R_386_TLS_GOTIE | R_386_TLS_IE_32) && got_slot.is_none();
    let tls = matches!(
        rtype,
        R_386_TLS_GOTDESC
            | R_386_TLS_IE
            | R_386_TLS_GOTIE
            | R_386_TLS_IE_32
            | R_386_TLS_GD
            | R_386_TLS_GD_32
            | R_386_TLS_LDM
            | R_386_TLS_LDM_32
    );
    let addend = if tls && got_slot.is_some() || local_ie && !layout.lld { 0 } else { site.addend };
    // A word the loader binds symbolically holds just its addend (REL).
    let symbolic = rtype == R_386_32 && {
        let sym_idx = target.sym.index();
        let global = (sym_idx >= obj.first_global)
            .then(|| resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global]);
        let allocated = obj.sections[job.section.section().index()].sh_flags & SHF_ALLOC != 0;
        // An import's plain PLT entry (calls only) is no address the word
        // could hold: the loader fills it, as the dynamic writer decided.
        let symbol = match global {
            Some(_) if site.symbol != 0 && allocated => match global {
                Some(g) if layout.global_flags[g.index()] & bald_reloc_scan::GF_BASE_REL == 0 => 0,
                _ => site.symbol,
            },
            _ => site.symbol,
        };
        layout.symbolic_word(obj, resolution, job, global, symbol)
            // GNU can bind an IFUNC's GOT locally while leaving its data
            // words symbolic. Match the dynamic writer's retained flag pair:
            // REL stores A here, so adding a local stub would corrupt S + A.
            || layout.shared && allocated && global.is_some_and(|id| {
                let mask = bald_reloc_scan::GF_IFUNC | bald_reloc_scan::GF_INTERPOSABLE;
                layout.global_flags[id.index()] & mask == mask
            })
    };
    let symbol = if symbolic {
        0
    } else if let Some((_, resolver)) = ifunc.filter(|_| {
        rtype == R_386_32 && site.addend == 0 && obj.sections[job.section.section().index()].sh_flags & SHF_ALLOC != 0
    }) {
        // The IRELATIVE record's in-place addend: the dynamic writer puts
        // the same value here. A word with an addend is the `.iplt` stub's
        // address plus it instead (`bald_reloc::base_relative_site`).
        resolver as i64
    } else if rtype == R_386_SIZE32 {
        // A SIZE relocation's S is the symbol's size.
        let section = job.section.section().index();
        layout.size_in_place(obj, resolution, section, target).unwrap_or(0) as i64
    } else if rtype == R_386_PC32 && (layout.pie || layout.shared) && loader_pc32(&site, target) {
        // The loader adds S - P to the addend kept in place.
        (job.addr + offset as u64) as i64
    } else if rtype == R_386_PC32 && site.symbol == 0 && !layout.pie && !layout.shared && library_symbol(&site, target)
    {
        // Position-dependent code's PC32 to a library function without a
        // canonical PLT entry names its plain one, as GNU ld's does (the
        // dynamic writer gives a loader-filled word its addend instead).
        site.call_symbol(true)
    } else if rtype == R_386_PLT32 {
        // L+A-P applies to data tables too. Weak imports have S=0, so
        // they need L explicitly when the code-only routing did not run.
        let symbol = site.call_symbol(true);
        if symbol == 0 && !layout.shared {
            bald_output_apply_routing::plt_address(obj, resolution, layout, job, target.sym.index()).unwrap_or(symbol)
        } else {
            symbol
        }
    } else {
        site.symbol
    };
    apply(
        dst,
        ApplyInput {
            offset,
            rtype,
            symbol,
            addend,
            place: (job.addr + offset as u64) as i64,
            thread_pointer: if layout.lld && symbol == 0 && layout.weak_tls(obj, resolution, target) {
                0
            } else {
                layout.tp_addr as i64
            },
            tls_base: layout.tls_vaddr as i64,
            // The base PIC code holds in %ebx: `.got.plt` when there is a
            // PLT, `.got` otherwise — `_GLOBAL_OFFSET_TABLE_`'s address.
            got: layout.got_base as i64,
            got_slot,
            relax_desc,
            lld: layout.lld,
        },
        err,
    )
}

/// Whether a PIC image's R_386_PC32 is the loader's dynamic record, as the
/// scan decided: in a PIE one naming a library's function, in a library one
/// naming any symbol the loader may bind elsewhere but an undefined weak.
#[cold]
fn loader_pc32(site: &Site<'_, '_>, target: InputSymbolId) -> bool {
    let (obj, index) = (site.obj, target.sym.index());
    index >= obj.first_global && obj.sections[site.job.section.section().index()].sh_flags & SHF_ALLOC != 0 && {
        let global = site.resolution.file_globals[target.file.index()][index - obj.first_global];
        if site.layout.shared {
            site.layout.global_flags[global.index()]
                & (bald_reloc_scan::GF_INTERPOSABLE
                    | bald_reloc_scan::GF_UNDEFINED_WEAK
                    | bald_reloc_scan::GF_RELAXABLE)
                == bald_reloc_scan::GF_INTERPOSABLE
        } else {
            bald_reloc_scan::dynamic_pc32(site.resolution, global)
        }
    }
}

/// Whether the relocation names a global a shared library defines.
#[cold]
fn library_symbol(site: &Site<'_, '_>, target: InputSymbolId) -> bool {
    let (obj, index) = (site.obj, target.sym.index());
    index >= obj.first_global && {
        let global = site.resolution.file_globals[target.file.index()][index - obj.first_global];
        site.layout.global_flags[global.index()] & bald_reloc_scan::GF_DYNAMIC != 0
    }
}

/// An IFUNC's `.igot` slot, which an R_386_IRELATIVE record fills, and its
/// resolver's address.
#[cold]
fn ifunc_slot(site: &Site<'_, '_>, ifunc: GotTarget) -> Result<(u64, u64)> {
    let layout = site.layout;
    let index = layout.iplt.slots.get(&ifunc).map(|slot| slot.index());
    if index.is_none() && site.rela.rtype() == R_386_32 {
        return Ok((0, site.symbol as u64));
    }
    index
        .and_then(|index| Some((index, *layout.iplt_resolvers.get(index)?)))
        .map(|(index, resolver)| (layout.igot_addr + 4 * index as u64, resolver))
        .ok_or_else(|| bald_error::internal("an i386 IFUNC reference without an .iplt stub"))
}
