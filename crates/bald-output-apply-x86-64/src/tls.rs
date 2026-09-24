use anyhow::Result;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_layout_types::GotEntry;
use bald_output_apply_util::{check_i32, write32, write32_at_off, write64_at_off};
use bald_reloc::got_target;
use bald_reloc_scan::{LdForm, tlsdesc_relaxable, tlsgd_relaxable, tlsld_form};

use crate::{ApplyInput, internal_reloc_err, reloc_err};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    TpOffset32,
    TpOffset64,
    DtpOffset32,
    DtpOffset64,
    GotTpOffset,
    GeneralDynamic,
    LocalDynamic,
    Descriptor,
    DescriptorCall,
}

#[inline(always)]
pub(crate) fn apply(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<bool> {
    match kind {
        Kind::TpOffset32 | Kind::TpOffset64 | Kind::DtpOffset32 | Kind::DtpOffset64 => {
            apply_offset(dst, input, kind)?;
            Ok(false)
        }
        Kind::GotTpOffset => {
            apply_got_tp_offset(dst, input)?;
            Ok(false)
        }
        Kind::GeneralDynamic => apply_general_dynamic(dst, input),
        Kind::LocalDynamic => apply_local_dynamic(dst, input),
        Kind::Descriptor => {
            apply_descriptor(dst, input)?;
            Ok(false)
        }
        Kind::DescriptorCall => {
            apply_descriptor_call(dst, input);
            Ok(false)
        }
    }
}

#[inline(always)]
fn apply_offset(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<()> {
    let ApplyInput {
        obj,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        thread_pointer,
        dynamic_thread_pointer,
        ..
    } = input;
    match kind {
        Kind::TpOffset32 => {
            let value = symbol + addend - thread_pointer;
            check_i32(value)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
            write32_at_off(dst, off, value as u32);
        }
        Kind::TpOffset64 => write64_at_off(dst, off, (symbol + addend - thread_pointer) as u64),
        Kind::DtpOffset32 => {
            let value = symbol + addend - dynamic_thread_pointer;
            check_i32(value)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "DTP offset out of range"))?;
            write32_at_off(dst, off, value as u32);
        }
        Kind::DtpOffset64 => {
            write64_at_off(dst, off, (symbol + addend - dynamic_thread_pointer) as u64)
        }
        _ => unreachable!(),
    }
    Ok(())
}

#[inline(always)]
fn apply_got_tp_offset(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        src,
        rela,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        place,
        thread_pointer,
        ..
    } = input;
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    // IE → LE, exactly where the scan left out the slot.
    if !layout.shared
        && !layout.dynamic.as_ref().is_some_and(|dynamic| {
            bald_reloc::interposable_gidx(obj, resolution, dynamic.preemptible, target_id).is_some()
        })
        && let Some(rewrite) =
            bald_reloc_scan::gottpoff_relaxable(rtype, src, rela.r_offset, addend)
    {
        let apx = rtype == bald_elf::R_X86_64_CODE_4_GOTTPOFF;
        bald_reloc_scan::rewrite_gottpoff(dst, off, src, rela.r_offset as usize, rewrite, apx);
        let value = symbol - thread_pointer;
        check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
        write32_at_off(dst, off, value as u32);
        return Ok(());
    }
    let target = got_target(obj, resolution, target_id)?;
    let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(target));
    let value = got_entry as i64 + addend - place;
    check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
    write32_at_off(dst, off, value as u32);
    Ok(())
}

#[inline(always)]
fn apply_general_dynamic(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<bool> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        src,
        rela,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        place,
        thread_pointer,
        ..
    } = input;

    // A shared library keeps the general-dynamic sequence and its tls_index.
    if layout.shared {
        let target = got_target(
            obj,
            resolution,
            InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym())),
        )?;
        let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsIndex(target));
        let value = entry as i64 + addend - place;
        check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
        write32_at_off(dst, off, value as u32);
        return Ok(false);
    }
    if !tlsgd_relaxable(src, rela.r_offset) {
        return Err(internal_reloc_err(
            obj,
            rtype,
            sym_idx,
            "internal error: unrelaxable TLSGD at apply time",
        ));
    }

    let imported = sym_idx >= obj.first_global
        && matches!(
            resolution.globals[resolution.file_globals[job.section.file().index()]
                [sym_idx - obj.first_global]
                .index()]
            .def,
            bald_resolve_types::Definition::Dynamic { .. }
        );
    if imported {
        // GD → IE: mov %fs:0,%rax; add x@gottpoff(%rip),%rax.
        const IE: [u8; 12] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x03, 0x05];
        dst[off - 4..off + 8].copy_from_slice(&IE);
        let target = got_target(
            obj,
            resolution,
            InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym())),
        )?;
        let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(target));
        let value = got_entry as i64 - (place + 12);
        check_i32(value)
            .map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT TP offset out of range"))?;
        write32(dst, off + 8, value as u32);
    } else {
        // GD → LE: mov %fs:0,%rax; add $x@tpoff,%rax.
        const LE: [u8; 12] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x81, 0xc0];
        dst[off - 4..off + 8].copy_from_slice(&LE);
        let value = symbol - thread_pointer;
        check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
        write32(dst, off + 8, value as u32);
    }
    Ok(true)
}

#[inline(always)]
fn apply_local_dynamic(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<bool> {
    let ApplyInput {
        obj,
        layout,
        src,
        rela,
        off,
        rtype,
        sym_idx,
        addend,
        place,
        thread_pointer,
        dynamic_thread_pointer,
        ..
    } = input;

    if layout.shared {
        let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex);
        let value = entry as i64 + addend - place;
        check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
        write32_at_off(dst, off, value as u32);
        return Ok(false);
    }

    let tls_size = (thread_pointer - dynamic_thread_pointer) as u32;
    match tlsld_form(src, rela.r_offset) {
        Some(LdForm::Direct) => {
            const LE: [u8; 8] = [0x31, 0xc0, 0x64, 0x48, 0x8b, 0x00, 0x48, 0x2d];
            dst[off - 3..off + 5].copy_from_slice(&LE);
            write32(dst, off + 5, tls_size);
        }
        Some(LdForm::Indirect) => {
            const LE: [u8; 9] = [0x48, 0x31, 0xc0, 0x64, 0x48, 0x8b, 0x00, 0x48, 0x2d];
            dst[off - 3..off + 6].copy_from_slice(&LE);
            write32(dst, off + 6, tls_size);
        }
        None => {
            return Err(internal_reloc_err(
                obj,
                rtype,
                sym_idx,
                "internal error: unrelaxable TLSLD at apply time",
            ));
        }
    }
    Ok(true)
}

#[inline(always)]
fn apply_descriptor(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        src,
        rela,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        place,
        thread_pointer,
        ..
    } = input;

    if layout.shared {
        let target = got_target(
            obj,
            resolution,
            InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym())),
        )?;
        let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsDesc(target));
        let value = entry as i64 + addend - place;
        check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
        write32_at_off(dst, off, value as u32);
        return Ok(());
    }
    let apx = rtype == bald_elf::R_X86_64_CODE_4_GOTPC32_TLSDESC;
    if !tlsdesc_relaxable(src, rela.r_offset, apx) {
        return Err(internal_reloc_err(
            obj,
            rtype,
            sym_idx,
            "internal error: unrelaxable TLSDESC at apply time",
        ));
    }

    let imported = sym_idx >= obj.first_global
        && matches!(
            resolution.globals[resolution.file_globals[job.section.file().index()]
                [sym_idx - obj.first_global]
                .index()]
            .def,
            bald_resolve_types::Definition::Dynamic { .. }
        );
    if imported {
        // DESC → IE: preserve the destination register and load its GOT slot.
        dst[off - 2] = 0x8b;
        let target = got_target(
            obj,
            resolution,
            InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym())),
        )?;
        let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(target));
        let value = got_entry as i64 + addend - place;
        check_i32(value)
            .map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT TP offset out of range"))?;
        write32_at_off(dst, off, value as u32);
    } else {
        // DESC → LE: rebuild the prefix because the register moves to ModRM.rm.
        if apx {
            dst[off - 3] = bald_reloc_scan::rex2_reg_to_rm(src[rela.r_offset as usize - 3]);
            dst[off - 1] = 0xc0 | ((src[rela.r_offset as usize - 1] >> 3) & 7);
        } else {
            let register = bald_reloc_scan::tlsdesc_register(src, rela.r_offset);
            dst[off - 3] = 0x48 | ((register >> 3) & 1);
            dst[off - 1] = 0xc0 | (register & 7);
        }
        dst[off - 2] = 0xc7;
        let value = symbol - thread_pointer;
        check_i32(value).map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
        write32_at_off(dst, off, value as u32);
    }
    Ok(())
}

#[inline(always)]
fn apply_descriptor_call(dst: &mut [u8], input: ApplyInput<'_, '_>) {
    // Executables replace call *(%rax) with a two-byte nop; shared libraries
    // keep the loader's real descriptor call.
    if !input.layout.shared {
        dst[input.off] = 0x66;
        dst[input.off + 1] = 0x90;
    }
}
