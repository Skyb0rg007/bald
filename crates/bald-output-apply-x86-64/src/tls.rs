use crate::ApplyInput;
use anyhow::Result;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_got_types::tls::Addend;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};
use bald_output_apply_x86_64_errors::reloc_err;
use bald_reloc::got_target;
use bald_reloc_scan::{GdForm, LdForm, tlsdesc_relaxable, tlsgd_form, tlsld_form};
#[inline(always)]
fn shared_initial_exec(input: ApplyInput<'_, '_>) -> bool {
    if !input.layout.shared || input.layout.lld {
        return false;
    }
    let target = got_target(
        input.obj,
        input.resolution,
        InputSymbolId::new(input.job.section.file(), SymbolId::from_u32(input.rela.sym())),
    );
    target.is_ok_and(|target| input.layout.got.get(&GotEntry::TpOff(target)).is_some())
}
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
pub(crate) fn apply<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<bool> {
    match kind {
        Kind::TpOffset32 | Kind::TpOffset64 | Kind::DtpOffset32 | Kind::DtpOffset64 => {
            apply_offset::<INSPECT>(dst, input, kind)?;
            Ok(false)
        }
        Kind::GotTpOffset => {
            apply_got_tp_offset::<INSPECT>(dst, input)?;
            Ok(false)
        }
        Kind::GeneralDynamic => apply_general_dynamic::<INSPECT>(dst, input),
        Kind::LocalDynamic => apply_local_dynamic::<INSPECT>(dst, input),
        Kind::Descriptor => {
            apply_descriptor::<INSPECT>(dst, input)?;
            Ok(false)
        }
        Kind::DescriptorCall => {
            apply_descriptor_call(dst, input);
            Ok(false)
        }
    }
}
#[inline(always)]
fn got_entry(input: ApplyInput<'_, '_>, kind: fn(GotTarget) -> GotEntry) -> Result<i64> {
    tls_entry(input, kind, 0, Addend::Ignore)
}
#[inline(always)]
fn tls_entry(input: ApplyInput<'_, '_>, kind: fn(GotTarget) -> GotEntry, addend: i64, policy: Addend) -> Result<i64> {
    let target = got_target(
        input.obj,
        input.resolution,
        InputSymbolId::new(input.job.section.file(), SymbolId::from_u32(input.rela.sym())),
    )?;
    Ok(input.layout.got_addr.wrapping_add(input.layout.got.tls_offset(target, kind, addend, policy)?) as i64)
}
#[inline(always)]
fn local_offset(input: ApplyInput<'_, '_>) -> i64 {
    let bias = if input.layout.lld { input.addend.wrapping_add(4) } else { 0 };
    tls_symbol(input).wrapping_sub(input.thread_pointer).wrapping_add(bias)
}
#[inline(always)]
fn tls_symbol(input: ApplyInput<'_, '_>) -> i64 {
    input.layout.tls_symbol(
        input.obj,
        input.resolution,
        InputSymbolId::new(input.job.section.file(), SymbolId::from_u32(input.rela.sym())),
        input.symbol,
    )
}
#[inline(always)]
fn put_i32<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>, value: i64, what: &str) -> Result<()> {
    if check_i32(value).is_err() {
        input.range_error::<INSPECT>(what)?;
    }
    unsafe { write32_at_off(dst, input.off, value as u32) };
    Ok(())
}
#[inline(always)]
fn imported(input: ApplyInput<'_, '_>) -> bool {
    let ApplyInput { job, obj, resolution, sym_idx, layout, .. } = input;
    sym_idx >= obj.first_global
        && layout.global_flags[resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global].index()]
            & bald_reloc_scan::GF_INTERPOSABLE
            != 0
}
#[inline(always)]
fn apply_offset<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<()> {
    let ApplyInput { off, symbol, addend, thread_pointer, dynamic_thread_pointer, .. } = input;
    // GNU executable code consumes DTPOFF32/64 after LD -> LE relaxation.
    let dtp = if matches!(kind, Kind::DtpOffset32 | Kind::DtpOffset64)
        && !input.layout.lld
        && !input.layout.shared
        && input.obj.sections[input.job.section.section().index()].sh_flags & bald_elf_types::SHF_EXECINSTR != 0
    {
        thread_pointer
    } else {
        bald_output_apply_routing::tls::weak_dtp_base(
            input.obj,
            input.resolution,
            input.job.section.file(),
            input.sym_idx,
            dynamic_thread_pointer,
        )
    };
    let dtp_value = symbol.wrapping_add(addend).wrapping_sub(dtp);
    match kind {
        Kind::TpOffset32 => put_i32::<INSPECT>(
            dst,
            input,
            tls_symbol(input).wrapping_add(addend).wrapping_sub(thread_pointer),
            "TP offset out of range",
        )?,
        Kind::TpOffset64 => unsafe {
            write64_at_off(dst, off, (tls_symbol(input).wrapping_add(addend).wrapping_sub(thread_pointer)) as u64)
        },
        Kind::DtpOffset32 => {
            // GNU's executable code uses the block-end module anchor, so
            // DTPOFF32 is TP-relative there. Data and shared output stay DTP-relative.
            let value = if !input.layout.lld
                && !input.layout.shared
                && input.obj.sections[input.job.section.section().index()].sh_flags & bald_elf_types::SHF_EXECINSTR != 0
            {
                symbol.wrapping_add(addend).wrapping_sub(thread_pointer)
            } else {
                dtp_value
            };
            put_i32::<INSPECT>(dst, input, value, "DTP offset out of range")?;
        }
        Kind::DtpOffset64 => unsafe { write64_at_off(dst, off, dtp_value as u64) },
        Kind::GotTpOffset | Kind::GeneralDynamic | Kind::LocalDynamic | Kind::Descriptor | Kind::DescriptorCall => {
            unreachable!()
        }
    }
    Ok(())
}
#[inline(always)]
fn apply_got_tp_offset<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let ApplyInput { layout, src, rela, off, rtype, addend, place, .. } = input;
    if !layout.shared
        && !imported(input)
        && let Some(rewrite) = bald_reloc_scan::gottpoff_relaxable(rtype, src, rela.r_offset)
    {
        let apx = rtype == bald_elf_types::R_X86_64_CODE_4_GOTTPOFF;
        bald_reloc_scan::rewrite_gottpoff(dst, off, src, rela.r_offset as usize, rewrite, apx);
        let offset = local_offset(input);
        return put_i32::<INSPECT>(dst, input, offset, "TP offset out of range");
    }
    if addend != -4 {
        return Err(reloc_err(
            input.obj,
            rtype,
            input.sym_idx,
            "initial-exec TLS GOT relocation requires the PC-relative -4 addend",
        ));
    }
    let slot = got_entry(input, GotEntry::TpOff)?;
    put_i32::<INSPECT>(dst, input, slot.wrapping_add(addend).wrapping_sub(place), "GOT out of range")
}
#[inline(always)]
fn apply_general_dynamic<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<bool> {
    let ApplyInput { obj, layout, src, rela, off, rtype, sym_idx, addend, place, .. } = input;
    let initial_exec = shared_initial_exec(input);
    if layout.shared && !initial_exec {
        let slot = got_entry(input, GotEntry::TlsIndex)?;
        put_i32::<INSPECT>(dst, input, slot.wrapping_add(addend).wrapping_sub(place), "GOT out of range")?;
        return Ok(false);
    }
    let Some(form) = tlsgd_form(src, rela.r_offset) else {
        return Err(reloc_err(obj, rtype, sym_idx, "is not in a TLS code sequence that can be relaxed"));
    };
    match (form, imported(input) || initial_exec) {
        (GdForm::Small, true) => {
            const IE: [u8; 12] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x03, 0x05];
            dst[off - 4..off + 8].copy_from_slice(&IE);
            let value = tls_entry(
                input,
                GotEntry::TpOff,
                if layout.lld { addend.wrapping_add(4) } else { 0 },
                Addend::Address,
            )? - (place + 12);
            if check_i32(value).is_err() {
                input.range_error::<INSPECT>("GOT TP offset out of range")?;
            }
            Le::put_at::<u32>(dst, off + 8, value as u32);
        }
        (GdForm::Small, false) => {
            const LE: [u8; 12] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x81, 0xc0];
            dst[off - 4..off + 8].copy_from_slice(&LE);
            let value = local_offset(input);
            if check_i32(value).is_err() {
                input.range_error::<INSPECT>("TP offset out of range")?;
            }
            Le::put_at::<u32>(dst, off + 8, value as u32);
        }
        // Large model: MOV FS, ADD/LEA TP offset, then a six-byte NOP.
        (GdForm::Large, imported) => {
            const MOV_FS: [u8; 9] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0];
            const NOPW: [u8; 6] = [0x66, 0x0f, 0x1f, 0x44, 0, 0];
            dst[off - 3..off + 6].copy_from_slice(&MOV_FS);
            dst[off + 13..off + 19].copy_from_slice(&NOPW);
            let value = if imported {
                dst[off + 6..off + 9].copy_from_slice(&[0x48, 0x03, 0x05]);
                tls_entry(input, GotEntry::TpOff, if layout.lld { addend.wrapping_add(4) } else { 0 }, Addend::Address)?
                    - (place + 13)
            } else {
                dst[off + 6..off + 9].copy_from_slice(&[0x48, 0x8d, 0x80]);
                local_offset(input)
            };
            if check_i32(value).is_err() {
                input.range_error::<INSPECT>("TP offset out of range")?;
            }
            Le::put_at::<u32>(dst, off + 9, value as u32);
        }
    }
    Ok(true)
}
#[inline(always)]
fn apply_local_dynamic<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<bool> {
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
        let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?;
        put_i32::<INSPECT>(dst, input, (entry as i64).wrapping_add(addend).wrapping_sub(place), "GOT out of range")?;
        return Ok(false);
    }
    // GNU executable DTPOFF32 code fields are TP-relative; lld keeps
    // them module-relative and therefore still needs the block-start bias.
    let tls_size = if layout.lld { (thread_pointer - dynamic_thread_pointer) as u32 } else { 0 };
    match tlsld_form(src, rela.r_offset) {
        Some(LdForm::Direct) => {
            const LE: [u8; 8] = [0x31, 0xc0, 0x64, 0x48, 0x8b, 0x00, 0x48, 0x2d];
            dst[off - 3..off + 5].copy_from_slice(&LE);
            Le::put_at::<u32>(dst, off + 5, tls_size);
        }
        Some(LdForm::Indirect) => {
            const LE: [u8; 9] = [0x48, 0x31, 0xc0, 0x64, 0x48, 0x8b, 0x00, 0x48, 0x2d];
            dst[off - 3..off + 6].copy_from_slice(&LE);
            Le::put_at::<u32>(dst, off + 6, tls_size);
        }
        Some(LdForm::Large) => {
            const LE: [u8; 11] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x2d];
            const NOPL: [u8; 7] = [0x0f, 0x1f, 0x80, 0, 0, 0, 0];
            dst[off - 3..off + 8].copy_from_slice(&LE);
            Le::put_at::<u32>(dst, off + 8, tls_size);
            dst[off + 12..off + 19].copy_from_slice(&NOPL);
        }
        None => {
            return Err(reloc_err(obj, rtype, sym_idx, "is not in a TLS code sequence that can be relaxed"));
        }
    }
    Ok(true)
}
#[inline(always)]
fn apply_descriptor<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let ApplyInput { obj, layout, src, rela, off, rtype, sym_idx, addend, place, .. } = input;
    let initial_exec = shared_initial_exec(input);
    if layout.shared && !initial_exec {
        let slot = got_entry(input, GotEntry::TlsDesc)?;
        return put_i32::<INSPECT>(dst, input, slot.wrapping_add(addend).wrapping_sub(place), "GOT out of range");
    }
    let apx = rtype == bald_elf_types::R_X86_64_CODE_4_GOTPC32_TLSDESC;
    if !tlsdesc_relaxable(src, rela.r_offset, apx) {
        return Err(reloc_err(obj, rtype, sym_idx, "is not in a TLS code sequence that can be relaxed"));
    }
    if imported(input) || initial_exec {
        dst[off - 2] = 0x8b;
        let slot =
            tls_entry(input, GotEntry::TpOff, if layout.lld { addend.wrapping_add(4) } else { 0 }, Addend::Address)?;
        put_i32::<INSPECT>(dst, input, slot.wrapping_sub(4).wrapping_sub(place), "GOT TP offset out of range")?;
    } else {
        // DESC → LE: rebuild the prefix because the register moves to ModRM.rm.
        if apx {
            dst[off - 3] = bald_x86_got_relax::rex2_reg_to_rm(src[rela.r_offset as usize - 3]);
            dst[off - 1] = 0xc0 | ((src[rela.r_offset as usize - 1] >> 3) & 7);
        } else {
            let register = bald_reloc_scan::tlsdesc_register(src, rela.r_offset);
            dst[off - 3] = 0x48 | ((register >> 3) & 1);
            dst[off - 1] = 0xc0 | (register & 7);
        }
        dst[off - 2] = 0xc7;
        put_i32::<INSPECT>(dst, input, local_offset(input), "TP offset out of range")?;
    }
    Ok(())
}
#[inline(always)]
fn apply_descriptor_call(dst: &mut [u8], input: ApplyInput<'_, '_>) {
    if !input.layout.shared || shared_initial_exec(input) {
        dst[input.off] = 0x66;
        dst[input.off + 1] = 0x90;
    }
}
