//! x86-64 relocation encodings and TLS/GOT relaxations.

use anyhow::{Result, bail};

use bald_elf::*;
use bald_input_types::ObjectFile;
use bald_layout_types::{DynInfo, GotEntry, Layout};
use bald_output_apply_types::Job;
use bald_output_apply_util::{check_i32, reloc_width, write32, write32_at_off, write64_at_off};
use bald_reloc::{
    GotUse, LdForm, classify_gotpcrel, got_target, tlsdesc_relaxable, tlsgd_relaxable, tlsld_form,
};
use bald_resolve::Resolution;

#[cold]
#[inline(never)]
fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        rtype_name(rtype),
        String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx])),
        what
    )
}

#[inline]
fn got_addr_offset(
    file: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: &Layout,
    sym_idx: usize,
) -> Result<u64> {
    if sym_idx >= obj.first_global {
        let gidx = resolution.file_globals[file as usize][sym_idx - obj.first_global];
        let off = layout.got_addr_off_global[gidx as usize];
        if off != u32::MAX {
            return Ok(off as u64);
        }
    }
    let target = got_target(file, obj, resolution, sym_idx as u32)?;
    Ok(layout.got.offset_of(GotEntry::Addr(target)))
}

pub struct ApplyInput<'a> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile,
    pub resolution: &'a Resolution,
    pub layout: &'a Layout,
    pub src: &'static [u8],
    pub rela: &'a Rela,
    pub shared_dyn: Option<&'a DynInfo>,
    pub off: usize,
    pub rtype: u32,
    pub sym_idx: usize,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
    pub dynamic_thread_pointer: i64,
}

/// Apply one x86-64 relocation. The boolean reports whether a paired
/// `__tls_get_addr` relocation was consumed by an executable TLS rewrite.
/// Always inline this back into the const-generic section loop: the split is
/// a source-level boundary, not an extra call in the relocation hot path.
#[inline(always)]
pub fn apply(dst: &mut [u8], input: ApplyInput<'_>) -> Result<bool> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        src,
        rela,
        shared_dyn,
        off,
        rtype,
        sym_idx,
        symbol: s,
        addend: a,
        place: p,
        thread_pointer: tp,
        dynamic_thread_pointer: dtp,
    } = input;

    // Widened bounds check: every x86-64 arm writes at most 8 bytes, so
    // `off + 8 <= dst.len()` admits without touching the width table.
    // Only relocations within 8 bytes of the section's end take the
    // precise per-type check — semantics are identical, but the hot
    // path drops the table load (~5 instructions on every relocation).
    if off + 8 > dst.len() && off + reloc_width(rtype) > dst.len() {
        return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
    }

    match rtype {
        R_X86_64_64 => write64_at_off(dst, off, (s + a) as u64),
        R_X86_64_PC64 => write64_at_off(dst, off, (s + a - p) as u64),
        R_X86_64_32 => {
            let v = s + a;
            if v as u64 > u32::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_32",
                ));
            }
            write32_at_off(dst, off, v as u32);
        }
        R_X86_64_32S => {
            let v = s + a;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_32S"))?;
            write32_at_off(dst, off, v as u32);
        }
        R_X86_64_PC32 | R_X86_64_PLT32 => {
            // With no shared libraries a PLT is unnecessary: calls go
            // straight to the definition. In a shared library, a call to
            // a preemptible export routes through its PLT entry so the
            // loader can interpose it. (Imports already carry their
            // canonical PLT address as their value.)
            let mut sv = s;
            if let Some(d) = shared_dyn
                && sym_idx >= obj.first_global
            {
                let gidx = resolution.file_globals[job.file as usize][sym_idx - obj.first_global];
                if d.preemptible.contains(&gidx) && d.plt_map.contains_key(&gidx) {
                    sv = d.plt_addr(&layout.outsecs, gidx) as i64;
                }
            }
            let v = sv + a - p;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range (target too far)"))?;
            write32_at_off(dst, off, v as u32);
        }
        R_X86_64_16 => {
            let v = s + a;
            if v as u64 > u16::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_16",
                ));
            }
            dst[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes());
        }
        R_X86_64_PC16 => {
            let v = s + a - p;
            if v < i16::MIN as i64 || v > i16::MAX as i64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_PC16",
                ));
            }
            dst[off..off + 2].copy_from_slice(&(v as i16).to_le_bytes());
        }
        R_X86_64_8 => {
            let v = s + a;
            if v as u64 > u8::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_8",
                ));
            }
            dst[off] = v as u8;
        }
        R_X86_64_PC8 => {
            let v = s + a - p;
            if v < i8::MIN as i64 || v > i8::MAX as i64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_PC8",
                ));
            }
            dst[off] = v as i8 as u8;
        }
        R_X86_64_GOTPC32 => {
            let v = layout.got_addr as i64 + a - p;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_GOTPC32"))?;
            write32_at_off(dst, off, v as u32);
        }
        // Large code model (-mcmodel=large): 64-bit GOT-relative forms, no
        // range check (that is the whole point of the large model).
        R_X86_64_GOTPC64 => write64_at_off(dst, off, (layout.got_addr as i64 + a - p) as u64),
        R_X86_64_GOTOFF64 => write64_at_off(dst, off, (s + a - layout.got_addr as i64) as u64),
        R_X86_64_GOT64 => {
            let slot = got_addr_offset(job.file, obj, resolution, layout, sym_idx)?;
            write64_at_off(dst, off, (slot as i64 + a) as u64);
        }
        R_X86_64_PLTOFF64 => {
            // L + A - GOT. L is the PLT entry; a preemptible export in a
            // shared library routes through its PLT, otherwise the symbol's
            // own address (imports already carry their canonical PLT value).
            let mut sv = s;
            if let Some(d) = shared_dyn
                && sym_idx >= obj.first_global
            {
                let gidx = resolution.file_globals[job.file as usize][sym_idx - obj.first_global];
                if d.preemptible.contains(&gidx) && d.plt_map.contains_key(&gidx) {
                    sv = d.plt_addr(&layout.outsecs, gidx) as i64;
                }
            }
            write64_at_off(dst, off, (sv + a - layout.got_addr as i64) as u64);
        }
        R_X86_64_TPOFF32 => {
            let v = s + a - tp;
            check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
            write32_at_off(dst, off, v as u32);
        }
        R_X86_64_TPOFF64 => write64_at_off(dst, off, (s + a - tp) as u64),
        R_X86_64_DTPOFF32 => {
            let v = s + a - dtp;
            check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "DTP offset out of range"))?;
            write32_at_off(dst, off, v as u32);
        }
        R_X86_64_DTPOFF64 => write64_at_off(dst, off, (s + a - dtp) as u64),
        R_X86_64_GOTTPOFF => {
            let t = got_target(job.file, obj, resolution, rela.sym())?;
            let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t));
            let v = got_entry as i64 + a - p;
            check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
            write32_at_off(dst, off, v as u32);
        }
        R_X86_64_TLSGD => {
            // A shared library keeps the general-dynamic sequence: the
            // imm32 points at the tls_index GOT entry the loader fills
            // via DTPMOD64/DTPOFF64, and the paired __tls_get_addr call
            // relocates as an ordinary PLT call.
            if layout.shared {
                let t = got_target(job.file, obj, resolution, rela.sym())?;
                let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsIndex(t));
                let v = entry as i64 + a - p;
                check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                write32_at_off(dst, off, v as u32);
                return Ok(false);
            }
            if !tlsgd_relaxable(src, rela.r_offset) {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "internal error: unrelaxable TLSGD at apply time",
                ));
            }
            // Executables relax: IE when the TP offset is a load-time
            // fact (imported thread-locals), LE otherwise.
            let use_ie = sym_idx >= obj.first_global
                && matches!(
                    resolution.globals[resolution.file_globals[job.file as usize]
                        [sym_idx - obj.first_global]
                        as usize]
                        .def,
                    bald_resolve::Definition::Dynamic { .. }
                );
            if use_ie {
                // Relax GD → IE (thread-local imported from a DSO):
                //   lea x@tlsgd(%rip),%rdi; call __tls_get_addr
                // becomes
                //   mov %fs:0,%rax; add x@gottpoff(%rip),%rax
                // where the GOT slot holds the loader-supplied TP offset.
                const IE: [u8; 12] = [
                    0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, // mov %fs:0, %rax
                    0x48, 0x03, 0x05, // add imm32(%rip), %rax
                ];
                dst[off - 4..off + 8].copy_from_slice(&IE);
                let t = got_target(job.file, obj, resolution, rela.sym())?;
                let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t));
                // RIP-relative from the end of the 16-byte block (off+12).
                let v = got_entry as i64 - (p + 12);
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT TP offset out of range"))?;
                write32(dst, off + 8, v as u32);
            } else {
                // Relax GD → LE (thread-local defined in this executable):
                //   mov %fs:0,%rax; add $x@tpoff,%rax
                const LE: [u8; 12] = [
                    0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, // mov %fs:0, %rax
                    0x48, 0x81, 0xc0, // add $imm32, %rax
                ];
                dst[off - 4..off + 8].copy_from_slice(&LE);
                let v = s - tp;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
                write32(dst, off + 8, v as u32);
            }
        }
        R_X86_64_TLSLD => {
            // A shared library keeps the local-dynamic sequence against
            // the module's shared tls_index entry (DTPMOD64 + 0).
            if layout.shared {
                let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex);
                let v = entry as i64 + a - p;
                check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                write32_at_off(dst, off, v as u32);
                return Ok(false);
            }
            // Relax LD → LE: materialize the TLS block base in %rax
            // (what __tls_get_addr(offset 0) would return).
            let tls_size = (tp - dtp) as u32;
            match tlsld_form(src, rela.r_offset) {
                Some(LdForm::Direct) => {
                    const LE: [u8; 8] = [
                        0x31, 0xc0, // xor %eax, %eax
                        0x64, 0x48, 0x8b, 0x00, // mov %fs:(%rax), %rax
                        0x48, 0x2d, // sub $imm32, %rax
                    ];
                    dst[off - 3..off + 5].copy_from_slice(&LE);
                    write32(dst, off + 5, tls_size);
                }
                Some(LdForm::Indirect) => {
                    const LE: [u8; 9] = [
                        0x48, 0x31, 0xc0, // xor %rax, %rax
                        0x64, 0x48, 0x8b, 0x00, // mov %fs:(%rax), %rax
                        0x48, 0x2d, // sub $imm32, %rax
                    ];
                    dst[off - 3..off + 6].copy_from_slice(&LE);
                    write32(dst, off + 6, tls_size);
                }
                None => {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "internal error: unrelaxable TLSLD at apply time",
                    ));
                }
            }
        }
        R_X86_64_GOTPC32_TLSDESC => {
            // Shared library: no rewrite — point the lea at the 16-byte
            // descriptor the loader resolves via R_X86_64_TLSDESC.
            if layout.shared {
                let t = got_target(job.file, obj, resolution, rela.sym())?;
                let entry = layout.got_addr + layout.got.offset_of(GotEntry::TlsDesc(t));
                let v = entry as i64 + a - p;
                check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                write32_at_off(dst, off, v as u32);
                return Ok(false);
            }
            if !tlsdesc_relaxable(src, rela.r_offset) {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "internal error: unrelaxable TLSDESC at apply time",
                ));
            }
            let use_ie = layout.shared
                || (sym_idx >= obj.first_global
                    && matches!(
                        resolution.globals[resolution.file_globals[job.file as usize]
                            [sym_idx - obj.first_global]
                            as usize]
                            .def,
                        bald_resolve::Definition::Dynamic { .. }
                    ));
            if use_ie {
                // Relax DESC → IE: lea x@tlsdesc(%rip),%reg becomes
                // mov x@gottpoff(%rip),%reg; the slot holds the
                // loader-supplied TP offset (TPOFF64). Only the opcode
                // changes, so whichever register the lea named is kept
                // without decoding it.
                dst[off - 2] = 0x8b;
                let t = got_target(job.file, obj, resolution, rela.sym())?;
                let got_entry = layout.got_addr + layout.got.offset_of(GotEntry::TpOff(t));
                let v = got_entry as i64 + a - p;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT TP offset out of range"))?;
                write32_at_off(dst, off, v as u32);
            } else {
                // Relax DESC → LE: mov $x@tpoff, %reg. The destination
                // moves from ModRM.reg (extended by REX.R in the lea) to
                // ModRM.rm (extended by REX.B here), so the prefix is
                // rebuilt rather than reused.
                let reg = bald_reloc::tlsdesc_register(src, rela.r_offset);
                dst[off - 3] = 0x48 | ((reg >> 3) & 1);
                dst[off - 2] = 0xc7;
                dst[off - 1] = 0xc0 | (reg & 7);
                let v = s - tp;
                check_i32(v)
                    .map_err(|_| reloc_err(obj, rtype, sym_idx, "TP offset out of range"))?;
                write32_at_off(dst, off, v as u32);
            }
        }
        R_X86_64_TLSDESC_CALL => {
            // Executables relax the descriptor call to a 2-byte nop
            // (%rax already holds the TP offset); a shared library keeps
            // the real `call *(%rax)` into the loader's resolver.
            if !layout.shared {
                dst[off] = 0x66;
                dst[off + 1] = 0x90;
            }
        }
        R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
            // Must mirror the scan pass: only relaxable targets (concrete
            // link-time address) may become lea/direct; imports and
            // undefined-weak symbols keep the GOT slot.
            let use_kind = if bald_reloc::gotpcrel_relaxable(
                job.file,
                obj,
                resolution,
                layout.dynamic.as_ref().map(|d| &d.preemptible),
                rela.sym(),
            ) {
                classify_gotpcrel(
                    rtype,
                    src,
                    rela.r_offset,
                    a,
                    obj.sections[job.shndx as usize].sh_flags & SHF_EXECINSTR != 0,
                )
            } else {
                GotUse::Slot
            };
            match use_kind {
                GotUse::RelaxMovToLea => {
                    dst[off - 2] = 0x8d;
                    let v = s + a - p;
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                    })?;
                    write32_at_off(dst, off, v as u32);
                }
                GotUse::RelaxCallToDirect => {
                    dst[off - 2] = 0x67; // addr32 prefix keeps the length at 6 bytes
                    dst[off - 1] = 0xe8;
                    let v = s + a - p;
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                    })?;
                    write32_at_off(dst, off, v as u32);
                }
                GotUse::Slot => {
                    let got_entry = layout.got_addr
                        + got_addr_offset(job.file, obj, resolution, layout, sym_idx)?;
                    let v = got_entry as i64 + a - p;
                    check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                    write32_at_off(dst, off, v as u32);
                }
            }
        }
        other => {
            bail!("{}: unsupported relocation {}", obj.name, rtype_name(other));
        }
    }

    Ok(matches!(rtype, R_X86_64_TLSGD | R_X86_64_TLSLD))
}
