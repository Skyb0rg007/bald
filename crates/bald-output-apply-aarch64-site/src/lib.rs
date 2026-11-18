//! One AArch64 relocation as the shared apply loop hands it over: its GOT
//! slot, TLS form, PLT or veneer route and undefined-weak treatment, before
//! bald-output-apply-aarch64 does the arithmetic.

use anyhow::{Error, Result};
use bald_elf_types::{
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADR_PREL_PG_HI21_NC,
    R_AARCH64_CALL26, R_AARCH64_GOT_LD_PREL19, R_AARCH64_GOTPCREL32, R_AARCH64_JUMP26, R_AARCH64_LD_PREL_LO19,
    R_AARCH64_LD64_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_PLT32, R_AARCH64_PREL16, R_AARCH64_PREL64,
    R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21, R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12,
    R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PAGE21, R_AARCH64_TLSGD_ADR_PREL21, R_AARCH64_TLSGD_MOVW_G0_NC,
    R_AARCH64_TLSGD_MOVW_G1, R_AARCH64_TLSIE_LD_GOTTPREL_PREL19, R_AARCH64_TLSIE_MOVW_GOTTPREL_G1,
    R_AARCH64_TLSLD_ADD_LO12_NC, R_AARCH64_TLSLD_ADR_PREL21, R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC,
    R_AARCH64_TLSLD_LDST128_DTPREL_LO12, R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC, R_AARCH64_TLSLD_MOVW_DTPREL_G2,
    R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC, R_AARCH64_TLSLE_LDST128_TPREL_LO12, R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC,
    R_AARCH64_TLSLE_MOVW_TPREL_G2,
};
use bald_got_types::GotEntry;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_aarch64 as aarch64;
use bald_output_apply_aarch64_rare as rare;
use bald_output_apply_types::site::Site;
use bald_reloc::got_target;

/// Apply one AArch64 relocation; whether it consumed the next one (an IE
/// pair or a rewritten general-dynamic call, which then needs no
/// `__tls_get_addr`). Inlining retains the compile-time removal of this
/// entire path from the other instantiations of the outer loop.
/// `original` is the caller's immutable input section, shared by both pair
/// proofs even after the first half rewrites `dst`.
#[inline(always)]
pub fn apply_site<const BE: bool>(
    dst: &mut [u8],
    site: Site<'_, '_>,
    err: &dyn Fn(&str) -> Error,
    routes: impl bald_veneer_routes::calls::Lookup,
    (relas, index, original): (&bald_reloc_records::Relocations<'_>, usize, &[u8]),
) -> Result<bool> {
    if (580..=598).contains(&site.rela.rtype()) {
        if site.rela.rtype() == bald_aarch64_pauth::R_AARCH64_AUTH_ABS64 {
            return apply_authenticated(dst, site.job, site.obj, site.resolution, site.layout, site.rela, err);
        }
        return bald_output_apply_aarch64_auth::apply_site::<BE>(dst, &site, err);
    }
    let Site { job, obj, resolution, layout, rela, shared_dyn: _, mut symbol, mut addend } = site;
    let mut rtype = rela.rtype();
    let off = rela.r_offset as usize;
    let place = (job.addr + rela.r_offset) as i64;
    let mut thread_pointer = layout.tp_addr as i64;
    let sym_idx = SymbolId::from_u32(rela.sym()).index();
    // Debug fields cannot be relaxed into local-exec machine instructions.
    if layout.lld
        && obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0
        && matches!(
            rtype,
            R_AARCH64_TLSGD_ADR_PREL21
                ..=R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC
                    | R_AARCH64_ADR_GOT_PAGE
                    | R_AARCH64_LD64_GOT_LO12_NC
                    | R_AARCH64_LD64_GOTPAGE_LO15
                    | R_AARCH64_GOT_LD_PREL19
                    | R_AARCH64_GOTPCREL32
        )
    {
        return Err(err("is a GOT relocation in a non-allocated section, which has no GOT entry"));
    }
    // An undefined weak thread-local nothing bound sits at TP offset 0
    // (S = TP), as GNU ld and lld resolve it: for local-exec, and for the
    // general-dynamic sequences an executable relaxes to it.
    if symbol == 0
        && matches!(
            rtype,
            R_AARCH64_TLSLE_MOVW_TPREL_G2..=R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC
                | R_AARCH64_TLSLE_LDST128_TPREL_LO12
                | R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC
                | R_AARCH64_TLSGD_ADR_PREL21..=R_AARCH64_TLSGD_MOVW_G0_NC
                | rare::R_AARCH64_TLSDESC_LD_PREL19..=R_AARCH64_TLSDESC_CALL
        )
        && bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx).is_some()
    {
        symbol = thread_pointer;
    }
    if rtype == bald_elf_types::R_AARCH64_TLS_DTPREL64 {
        let imported_debug = layout.lld
            && obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0
            && layout.tls_loader_bound(
                obj,
                resolution,
                InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym())),
            );
        let value =
            if imported_debug { addend } else { symbol.wrapping_add(addend).wrapping_sub(layout.tls_vaddr as i64) };
        let bytes = if BE { value.to_be_bytes() } else { value.to_le_bytes() };
        dst.get_mut(off..off.wrapping_add(8)).ok_or_else(|| err("has out-of-bounds offset"))?.copy_from_slice(&bytes);
        return Ok(false);
    }
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    // GOT-relative forms reference a GOT slot's address, not the symbol's.
    // Address loads use an Addr slot, TLS initial-exec a TpOff slot, and a
    // kept TLSDESC descriptor a 16-byte TlsDesc slot.
    // Small offsets need only MOVZ, regardless of the load's base register.
    // Larger MOVZ/MOVK pairs require matching registers. Apply a proven pair
    // together; unpaired large offsets retain their allocated GOT entries.
    if !layout.shared
        && matches!(
            rtype,
            bald_elf_types::R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | bald_elf_types::R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC
        )
        && !layout.tls_loader_bound(obj, resolution, target_id)
    {
        let high = rtype == bald_elf_types::R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21;
        let offset =
            if symbol == 0 && bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx).is_some() {
                0
            } else {
                symbol.wrapping_sub(thread_pointer)
            }
            .wrapping_add(addend);
        if u32::try_from(offset).is_ok() {
            let small = u16::try_from(offset).is_ok();
            let pair = high && bald_aarch64_got_relax::tls_ie_pair(relas, index, original);
            if pair {
                let words = dst.get_mut(off..off + 8).ok_or_else(|| err("has out-of-bounds offset"))?;
                let base = u32::from_le_bytes(words[..4].try_into().unwrap()) & 31;
                let dest = u32::from_le_bytes(words[4..].try_into().unwrap()) & 31;
                let first = if small {
                    bald_aarch64_encoding::NOP
                } else {
                    0xd2a0_0000 | (((offset as u32 >> 16) & 0xffff) << 5) | base
                };
                let last = if small { 0xd280_0000 } else { 0xf280_0000 } | ((offset as u32 & 0xffff) << 5) | dest;
                words[..4].copy_from_slice(&first.to_le_bytes());
                words[4..].copy_from_slice(&last.to_le_bytes());
                return Ok(true);
            }
            if !high && small {
                let word = dst.get_mut(off..off + 4).ok_or_else(|| err("has out-of-bounds offset"))?;
                let register = u32::from_le_bytes(word.try_into().unwrap()) & 31;
                let insn = 0xd280_0000 | ((offset as u32) << 5) | register;
                word.copy_from_slice(&insn.to_le_bytes());
                return Ok(false);
            }
        }
    }
    let mut tls_shared = layout.shared;
    let got_slot = match rtype {
        // The scan keeps no slot for a target it relaxed every pair of.
        R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_LD64_GOTPAGE_LO15 => {
            if !layout.lld {
                addend = 0;
            }
            let target = got_target(obj, resolution, target_id)?;
            let offset = layout.got.get(&GotEntry::Addr(target));
            match offset {
                Some(offset) => Some(layout.got_addr + offset),
                None if layout.pie || !layout.lld || !layout.iplt.keys.is_empty() => {
                    bald_output_apply_routing::ifunc_address_slot(obj, resolution, layout, target_id)?
                }
                None => None,
            }
        }
        R_AARCH64_GOT_LD_PREL19 | R_AARCH64_GOTPCREL32 => {
            if !layout.lld && rtype == R_AARCH64_GOT_LD_PREL19 {
                addend = 0;
            }
            let target = got_target(obj, resolution, target_id)?;
            match layout.got.get(&GotEntry::Addr(target)) {
                Some(offset) => Some(layout.got_addr + offset),
                None => bald_output_apply_routing::ifunc_address_slot(obj, resolution, layout, target_id)?,
            }
        }
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G1..=R_AARCH64_TLSIE_LD_GOTTPREL_PREL19 => {
            if !layout.lld {
                addend = 0;
            }
            Some(layout.got_slot(obj, resolution, target_id, GotEntry::TpOff)?)
        }
        R_AARCH64_TLSDESC_ADR_PAGE21
        | R_AARCH64_TLSDESC_LD64_LO12
        | R_AARCH64_TLSDESC_ADD_LO12
        | R_AARCH64_TLSDESC_CALL => {
            // GNU ld addresses a kept descriptor itself, without the addend
            // its dynamic R_AARCH64_TLSDESC lacks too; lld adds it.
            if !layout.lld && (layout.shared || kept_descriptor(&site)?) {
                addend = 0;
            }
            if kept_descriptor(&site)? {
                Some(layout.got_slot(obj, resolution, target_id, GotEntry::TlsDesc)?)
            } else {
                let (slot, shared) = dynamic_tls(&site, GotEntry::TlsDesc)?;
                tls_shared = shared;
                slot
            }
        }
        R_AARCH64_TLSGD_ADR_PREL21
        | R_AARCH64_TLSGD_ADR_PAGE21
        | R_AARCH64_TLSGD_ADD_LO12_NC
        | R_AARCH64_TLSGD_MOVW_G1
        | R_AARCH64_TLSGD_MOVW_G0_NC => return general_dynamic(dst, &site, symbol, err),
        R_AARCH64_TLSLD_ADR_PREL21..=R_AARCH64_TLSLD_ADD_LO12_NC => {
            return local_dynamic(dst, &site, err);
        }
        rare::R_AARCH64_MOVW_GOTOFF_G0_NC
        | rare::R_AARCH64_MOVW_GOTOFF_G1
        | rare::R_AARCH64_LD64_GOTOFF_LO15
        | rare::R_AARCH64_TLSDESC_LD_PREL19
        | rare::R_AARCH64_TLSDESC_ADR_PREL21
        | rare::R_AARCH64_TLSDESC_OFF_G1..=rare::R_AARCH64_TLSDESC_ADD => {
            return rare_form(dst, &site, symbol, err);
        }
        // A local-dynamic variable's offset in the TLS block applies as the
        // local-exec form numbered alike, from the block's start.
        R_AARCH64_TLSLD_MOVW_DTPREL_G2..=R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC => {
            rtype += R_AARCH64_TLSLE_MOVW_TPREL_G2 - R_AARCH64_TLSLD_MOVW_DTPREL_G2;
            thread_pointer = layout.tls_vaddr as i64;
            None
        }
        R_AARCH64_TLSLD_LDST128_DTPREL_LO12 | R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC => {
            rtype -= R_AARCH64_TLSLD_LDST128_DTPREL_LO12 - R_AARCH64_TLSLE_LDST128_TPREL_LO12;
            thread_pointer = layout.tls_vaddr as i64;
            None
        }
        _ => None,
    };

    // The caller has resolved preemptible PLT targets. Calls beyond the
    // architectural branch range route through a layout-created veneer.
    let branch = matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26);
    let thunkable = branch || (layout.lld && rtype == R_AARCH64_PLT32);
    let page = matches!(rtype, R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC);
    let relative = matches!(
        rtype,
        R_AARCH64_ADR_PREL_LO21 | R_AARCH64_LD_PREL_LO19 | R_AARCH64_PREL64..=R_AARCH64_PREL16 | R_AARCH64_PLT32
    );
    let (mut branch_symbol, mut branch_addend) = (symbol, addend);
    // An undefined weak symbol nothing bound — no PLT entry took it, so it
    // is still zero — as GNU ld and lld have it: a branch to it goes
    // nowhere, ADRP addresses its own page, in reach from anywhere, and
    // ADR, a literal load or a relative word reach the place plus addend.
    if (branch || page || relative)
        && symbol == 0
        && (bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx).is_some()
            || (layout.lld && !page && sym_idx >= obj.first_global && {
                let global = resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
                resolution.globals[global.index()].is_undefined_weak()
            }))
    {
        if branch {
            if bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx).is_some() {
                return aarch64::unresolved_weak_branch(dst, off, err).map(|()| false);
            }
            branch_symbol = place + 4;
            branch_addend = 0;
        } else {
            branch_symbol = if page { place & !0xfff } else { place };
        }
    }
    let in_branch_range = |target: u64| {
        let distance = (target as i64).wrapping_sub(place);
        if branch {
            (-(1 << 27)..(1 << 27)).contains(&distance) && distance & 3 == 0
        } else {
            i32::try_from(distance).is_ok()
        }
    };
    if thunkable
        && let Some(routes) = layout.branch_routes
        && let Some(target) = routes.get(branch_symbol.wrapping_add(branch_addend) as u64)
        && in_branch_range(target)
    {
        // A direct in-range destination supersedes a veneer for the old chain.
        branch_symbol = target as i64;
        branch_addend = 0;
    } else if thunkable && let Some(veneer) = routes.get_at(place as u64, || (job.output.start() + off) as u64) {
        branch_symbol = veneer as i64;
        branch_addend = 0;
    }
    if layout.lld
        && layout.x86_relax
        && (page
            || rtype == bald_elf_types::R_AARCH64_ADD_ABS_LO12_NC
            || got_slot.is_none() && matches!(rtype, R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC))
        && !(symbol == 0 && bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx).is_some())
    {
        let got = matches!(rtype, R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC);
        let pair = if got {
            bald_aarch64_got_relax::adr_pair::<true>(relas, index, original)
        } else {
            bald_aarch64_got_relax::adr_pair::<false>(relas, index, original)
        };
        if let Some((first, register)) = pair {
            let adr_place = place.wrapping_add(if first { 4 } else { 0 });
            let distance = symbol.wrapping_sub(adr_place);
            if (-(1 << 20)..(1 << 20)).contains(&distance) {
                let word = if first {
                    bald_aarch64_encoding::NOP
                } else {
                    bald_aarch64_encoding::patch_adr(0x1000_0000 | register, distance)
                };
                dst.get_mut(off..off.wrapping_add(4))
                    .ok_or_else(|| err("has out-of-bounds offset"))?
                    .copy_from_slice(&word.to_le_bytes());
                return Ok(false);
            }
        }
    }
    // LLD writes `add xN, xN, #:tprel_hi12:x` as a nop when the high part is zero.
    if layout.lld && layout.x86_relax && rtype == bald_elf_types::R_AARCH64_TLSLE_ADD_TPREL_HI12 {
        let word = dst.get(off..off.wrapping_add(4)).ok_or_else(|| err("has out-of-bounds offset"))?;
        let insn = u32::from_le_bytes(word.try_into().unwrap_or_default());
        let value = branch_symbol.wrapping_add(branch_addend).wrapping_sub(thread_pointer);
        if insn & 0x1f == (insn >> 5) & 0x1f && (0..1 << 12).contains(&value) {
            dst[off..off + 4].copy_from_slice(&bald_aarch64_encoding::NOP.to_le_bytes());
            return Ok(false);
        }
    }
    aarch64::apply_with_mode::<BE>(
        dst,
        aarch64::ApplyInput {
            offset: off,
            rtype,
            symbol: branch_symbol,
            addend: branch_addend,
            place,
            thread_pointer,
            shared: tls_shared || kept_descriptor(&site)?,
            got_slot,
            got_addr: layout.got_addr,
        },
        layout.lld,
        err,
    )
    .map(|()| false)
}

/// Apply a traditional general-dynamic TLS relocation (`aarch64::tlsgd`):
/// kept in a shared library on a tls_index pair, relaxed in an executable
/// as a TLSDESC sequence is, with `symbol` as S. Out of line: the hot path
/// never builds its input.
#[inline(never)]
fn general_dynamic(dst: &mut [u8], site: &Site<'_, '_>, symbol: i64, err: &dyn Fn(&str) -> Error) -> Result<bool> {
    let &Site { job, layout, rela, .. } = site;
    in_bounds(dst, rela.r_offset, err)?;
    let (got_slot, shared) = dynamic_tls(site, GotEntry::TlsIndex)?;
    let input = aarch64::ApplyInput {
        offset: rela.r_offset as usize,
        rtype: rela.rtype(),
        symbol,
        addend: site.addend,
        place: (job.addr + rela.r_offset) as i64,
        thread_pointer: layout.tp_addr as i64,
        shared,
        got_slot,
        got_addr: layout.got_addr,
    };
    aarch64::tlsgd::apply(dst, input, err)
}

/// Apply a local-dynamic TLS relocation (`aarch64::tlsld`): kept on the
/// module's tls_index pair in a shared library, rewritten in an executable
/// with S as the TLS block's start. Out of line, as `general_dynamic`.
#[inline(never)]
fn local_dynamic(dst: &mut [u8], site: &Site<'_, '_>, err: &dyn Fn(&str) -> Error) -> Result<bool> {
    let &Site { job, layout, rela, .. } = site;
    in_bounds(dst, rela.r_offset, err)?;
    let got_slot =
        if layout.shared { Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?) } else { None };
    let input = aarch64::ApplyInput {
        offset: rela.r_offset as usize,
        rtype: rela.rtype(),
        symbol: layout.tls_vaddr as i64,
        addend: 0,
        place: (job.addr + rela.r_offset) as i64,
        thread_pointer: layout.tp_addr as i64,
        shared: layout.shared,
        got_slot,
        got_addr: layout.got_addr,
    };
    aarch64::tlsld::apply(dst, input, err)
}

/// Refuse a sequence's instruction at or past the section's end, before
/// the TLS writers index it.
fn in_bounds(dst: &[u8], offset: u64, err: &dyn Fn(&str) -> Error) -> Result<()> {
    if offset.checked_add(4).is_none_or(|end| end > dst.len() as u64) {
        return Err(err("has out-of-bounds offset"));
    }
    Ok(())
}

/// Apply a GOT-offset or tiny- or large-model TLSDESC relocation
/// (bald-output-apply-aarch64-rare), on an address slot or on a TLSDESC
/// one as the small model's sequence. Out of line, as `general_dynamic`.
#[cold]
#[inline(never)]
fn rare_form(dst: &mut [u8], site: &Site<'_, '_>, symbol: i64, err: &dyn Fn(&str) -> Error) -> Result<bool> {
    let &Site { job, obj, resolution, layout, rela, .. } = site;
    let rtype = rela.rtype();
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    let mut tls_shared = layout.shared;
    let got_slot = if rtype < rare::R_AARCH64_TLSDESC_LD_PREL19 {
        Some(layout.got_slot(obj, resolution, target_id, GotEntry::Addr)?)
    } else {
        if kept_descriptor(site)? {
            Some(layout.got_slot(obj, resolution, target_id, GotEntry::TlsDesc)?)
        } else {
            let (slot, shared) = dynamic_tls(site, GotEntry::TlsDesc)?;
            tls_shared = shared;
            slot
        }
    };
    let input = aarch64::ApplyInput {
        offset: rela.r_offset as usize,
        rtype,
        symbol,
        // A kept descriptor without the addend, as for the small model.
        addend: if !layout.lld && rtype < rare::R_AARCH64_TLSDESC_LD_PREL19
            || layout.shared && rtype >= rare::R_AARCH64_TLSDESC_LD_PREL19
        {
            0
        } else {
            site.addend
        },
        place: (job.addr + rela.r_offset) as i64,
        thread_pointer: layout.tp_addr as i64,
        shared: tls_shared || kept_descriptor(site)?,
        got_slot,
        got_addr: layout.got_addr,
    };
    rare::apply(dst, input, err).map(|()| false)
}

/// RELA must leave the complete signing schema untouched. Only a statically
/// unbound weak pointer keeps its unsigned addend without a signing schema.
#[cold]
fn apply_authenticated<'link>(
    dst: &mut [u8],
    job: &bald_output_apply_types::Job,
    obj: &bald_input_types::ObjectFile<'link>,
    resolution: &bald_resolve_types::Resolution<'link>,
    layout: &bald_output_apply_types::RelocationLayout<'_, 'link>,
    rela: &bald_elf_abi::Rela,
    err: &dyn Fn(&str) -> Error,
) -> Result<bool> {
    let off = rela.r_offset as usize;
    let target = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    let empty = bald_layout_types::GlobalSet::default();
    let binding = bald_pauth_data::Binding {
        files: layout.files,
        resolution,
        global_flags: layout.global_flags,
        preemptible: layout.dynamic.as_ref().map_or(&empty, |dynamic| dynamic.preemptible),
    };
    let field = dst
        .get_mut(off..off.checked_add(8).ok_or_else(|| err("has out-of-bounds offset"))?)
        .ok_or_else(|| err("has out-of-bounds offset"))?;
    if binding.classify(target) == bald_pauth_data::Kind::Null {
        field.copy_from_slice(&if obj.big_endian { rela.r_addend.to_be_bytes() } else { rela.r_addend.to_le_bytes() });
    } else if obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0 {
        return Err(err("authenticated data pointer requires an allocated section"));
    }
    Ok(false)
}

fn kept_descriptor(site: &Site<'_, '_>) -> Result<bool> {
    let rtype = site.rela.rtype();
    if !(560..=569).contains(&rtype) {
        return Ok(false);
    }
    let symbol = InputSymbolId::new(site.job.section.file(), SymbolId::from_u32(site.rela.sym()));
    let target = got_target(site.obj, site.resolution, symbol)?;
    Ok(site.layout.got.get(&GotEntry::TlsDesc(target)).is_some())
}

/// GNU merges GD/descriptor accesses with an IE use of the same target in
/// shared links. The shared-only scan removes the dynamic slot and leaves
/// the existing TP-offset slot; reuse the executable's instruction rewrite.
#[cold]
fn dynamic_tls(site: &Site<'_, '_>, kept: fn(bald_got_types::GotTarget) -> GotEntry) -> Result<(Option<u64>, bool)> {
    let symbol = InputSymbolId::new(site.job.section.file(), SymbolId::from_u32(site.rela.sym()));
    if site.layout.shared && !site.layout.lld {
        let target = got_target(site.obj, site.resolution, symbol)?;
        if site.layout.got.get(&kept(target)).is_none() {
            return Ok((Some(site.layout.got_slot(site.obj, site.resolution, symbol, GotEntry::TpOff)?), false));
        }
    }
    Ok((site.layout.general_dynamic_slot(site.obj, site.resolution, symbol, kept)?, site.layout.shared))
}
