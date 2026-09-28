//! Mach-O relocation application for arm64 and x86-64.

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_macho::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED,
    X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED,
    X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR,
    X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};
use bald_macho_core::{
    Arch, Def, Imports, MachoPlacements, OutSec, Placement, check_i32, is_tlvp_reloc,
};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_loh::{relocation_field, relocation_field32};
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_reloc_target::{
    RelocTargetContext, own_reloc_target, reloc_target, section_in_addr,
};

/// Link-wide tables shared by every per-section relocation job.
#[derive(Clone, Copy)]
pub struct RelocContext<'a> {
    pub out_secs: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub imports: &'a Imports,
    pub demangle: bool,
    pub sections: &'a bald_macho_reloc_target::SectionIndex<'a>,
}

pub fn apply_relocs_arm64(
    out: &mut [u8],
    context: &RelocContext<'_>,
    oi: ObjectId,
    si: InputSectionId,
    pl: Placement,
) -> Result<()> {
    let out_secs = context.out_secs;
    let placements = context.placements;
    let objects = context.objects;
    let object_names = context.object_names;
    let globals = context.globals;
    let imports = context.imports;
    let target_context = RelocTargetContext {
        out_secs,
        placements,
        objects,
        object_names,
        globals,
        demangle: context.demangle,
    };
    let obj = &objects[oi.index()];
    let sec = &obj.sections[si.index()];
    let out_base = out_secs[pl.out_sec.index()].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec.index()].addr + pl.offset;

    // ARM64_RELOC_ADDEND carries an explicit addend for the *next* relocation.
    let mut pending_addend: i64 = 0;

    // Process in FILE order: a pair's pseudo-entry (ADDEND, SUBTRACTOR)
    // precedes its partner in array order, not by address.
    let relocs = &sec.relocs;
    let mut idx = 0;
    while idx < relocs.len() {
        let r = relocs[idx];
        let rtype = r.r_type();

        if rtype == ARM64_RELOC_ADDEND {
            pending_addend = r.symbolnum() as i64;
            idx += 1;
            continue;
        }

        // ARM64_RELOC_SUBTRACTOR is a pair: (SUBTRACTOR from, UNSIGNED to).
        if rtype == ARM64_RELOC_SUBTRACTOR {
            let r2 = *relocs
                .get(idx + 1)
                .context("ARM64_RELOC_SUBTRACTOR without its paired relocation")?;
            let from = reloc_target(&target_context, oi, r)?;
            let to = if sec.sectname == "__eh_frame" {
                own_reloc_target(&target_context, oi, r2)?
            } else {
                reloc_target(&target_context, oi, r2)?
            };
            let field = (out_base as i64 + r.r_address as i64) as usize;
            // The pair's addend lives IN the field. An FDE's pc_begin, for
            // one, is `func - .` against the section-start label, the field
            // holding -(offset of the field within the section).
            let width = r.field_width();
            match width {
                4 | 8 => {}
                w => bail!("{}: SUBTRACTOR width {w}", obj.name),
            }
            let mut output = relocation_field(out, field, width, &obj.name)?;
            let addend = output.read_signed();
            let value = to as i64 - from as i64 + addend + pending_addend;
            output.write_signed(value);
            pending_addend = 0;
            idx += 2;
            continue;
        }

        // Dylib imports: a call goes through the symbol's stub, a GOT load
        // through its GOT slot, and a bare 64-bit pointer is bound by dyld at
        // load time (leave the field holding just the addend).
        let external_symbol_id = r.is_extern().then(|| SymbolId::from_raw(r.symbolnum()));
        let import_name = if let Some(symbol_id) = external_symbol_id {
            let sym = &obj.symbols[symbol_id.index()];
            (!sym.is_defined_sect())
                .then(|| object_names.get(InputSymbolId::new(oi, symbol_id)))
                .filter(|name| imports.names.contains(name))
        } else {
            None
        };
        let import_target = match (import_name, rtype) {
            (Some(n), ARM64_RELOC_BRANCH26) => Some(imports.stub[&n]),
            (
                Some(n),
                ARM64_RELOC_GOT_LOAD_PAGE21
                | ARM64_RELOC_GOT_LOAD_PAGEOFF12
                | ARM64_RELOC_POINTER_TO_GOT,
            ) => Some(imports.got[&n]),
            (Some(_), ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER) => {
                // Bound by dyld; leave the field (dyld writes symbol + addend).
                pending_addend = 0;
                idx += 1;
                continue;
            }
            _ => None,
        };
        let objc_stub_target = if let Some(symbol_id) = external_symbol_id
            && rtype == ARM64_RELOC_BRANCH26
        {
            imports
                .objc_stub
                .get(&object_names.get(InputSymbolId::new(oi, symbol_id)))
                .copied()
        } else {
            None
        };
        // A GOT-kind relocation against a symbol DEFINED in this image gets a
        // local GOT slot holding that symbol's address (see Imports::local_got).
        let local_got_target = if import_target.is_none()
            && let Some(symbol_id) = external_symbol_id
        {
            match rtype {
                ARM64_RELOC_GOT_LOAD_PAGE21
                | ARM64_RELOC_GOT_LOAD_PAGEOFF12
                | ARM64_RELOC_POINTER_TO_GOT => imports
                    .local_got
                    .get(&object_names.get(InputSymbolId::new(oi, symbol_id)))
                    .copied(),
                _ => None,
            }
        } else {
            None
        };
        // A TLVP reference resolves to the symbol's __thread_ptrs slot, then is
        // applied exactly like the corresponding GOT page/pageoff form.
        let tlv_target = if is_tlvp_reloc(Arch::Arm64, rtype)
            && let Some(symbol_id) = external_symbol_id
        {
            imports
                .tlv
                .get(&object_names.get(InputSymbolId::new(oi, symbol_id)))
                .copied()
        } else {
            None
        };

        let target = match import_target
            .or(objc_stub_target)
            .or(local_got_target)
            .or(tlv_target)
        {
            Some(t) => t,
            None => reloc_target(&target_context, oi, r)?,
        };
        let addend = pending_addend;
        pending_addend = 0;
        let field = (out_base as i64 + r.r_address as i64) as usize;
        let p = out_addr + r.r_address as u64; // address of the field being patched
        // `symbol + addend` is resolved through the atom that actually holds
        // the target, not by offsetting the symbol's own address: with
        // sections cut into atoms those differ whenever the addend reaches
        // past the symbol's piece. This covers every relocation kind, whether
        // the addend came from ARM64_RELOC_ADDEND or an UNSIGNED field.
        let symbol_plus = |addend: u64| -> Option<u64> {
            let sym = obj.symbols.get(external_symbol_id?.index())?;
            if !sym.is_defined_sect() || (sym.is_weak_def() && sym.is_ext()) {
                return None;
            }
            (context.sections).addr_in_object(
                out_secs,
                placements,
                oi,
                sym.n_value.wrapping_add(addend),
            )
        };
        let mut s = (target as i64 + addend) as u64;
        if addend != 0
            && let Some(a) = symbol_plus(addend as u64)
        {
            s = a;
        }

        match rtype {
            // Resolved like an 8-byte absolute, except that the addend is
            // the field's LOW half only — the high half is the signing
            // scheme, which the chained record carries instead.
            ARM64_RELOC_AUTHENTICATED_POINTER => {
                let mut output = relocation_field(out, field, 8, &obj.name)?;
                let f = output.read();
                let (_, addend) = bald_macho_chain_encoding::decode_auth(f);
                output.write(s.wrapping_add(addend as u64));
            }
            ARM64_RELOC_UNSIGNED => {
                // The addend is IMPLICIT, in the field (e.g. Swift class
                // metadata's `rodata + 2` flag bit). An extern relocation's
                // field holds just the addend; a section-based one holds the
                // target's in-object ADDRESS, so the section's address comes
                // off to leave the addend.
                let baseline = if r.is_extern() {
                    0
                } else {
                    section_in_addr(objects, oi, r)
                };
                let mut output = relocation_field(out, field, r.field_width(), &obj.name)?;
                let implicit = output.read().wrapping_sub(baseline);
                let mut v = s.wrapping_add(implicit);
                if implicit != 0
                    && let Some(a) = symbol_plus(implicit)
                {
                    v = a;
                }
                output.write(v);
            }
            ARM64_RELOC_BRANCH26 => {
                let disp = s as i64 - p as i64;
                if !(-(1 << 27)..(1 << 27)).contains(&disp) || disp & 3 != 0 {
                    bail!("{}: BRANCH26 out of range", obj.name);
                }
                let imm = ((disp >> 2) & 0x03ff_ffff) as u32;
                let mut output = relocation_field32(out, field, &obj.name)?;
                output.write_le(bald_aarch64_encoding::patch_field(
                    output.read_le(),
                    0,
                    26,
                    imm,
                ));
            }
            ARM64_RELOC_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGE21 => {
                let page_s = s & !0xfff;
                let page_p = p & !0xfff;
                let disp = page_s as i64 - page_p as i64;
                let mut output = relocation_field32(out, field, &obj.name)?;
                output.write_le(bald_aarch64_encoding::patch_adr(
                    output.read_le(),
                    disp >> 12,
                ));
            }
            ARM64_RELOC_PAGEOFF12
            | ARM64_RELOC_GOT_LOAD_PAGEOFF12
            | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                let off = (s & 0xfff) as u32;
                let mut output = relocation_field32(out, field, &obj.name)?;
                let insn = output.read_le();
                // The imm12 of an unsigned-offset LDR/STR counts ACCESS UNITS,
                // not bytes, so the byte offset has to be shifted down by the
                // access size. An ADD immediate counts bytes and is left alone.
                //
                // For the integer forms the shift is the size field alone. The
                // SIMD&FP forms (V, bit 26) extend it with opc<1> (bit 23): a
                // 128-bit `ldr q` encodes size = 00 with opc<1> = 1.
                let is_ldst = (insn & 0x3b00_0000) == 0x3900_0000;
                let scaled = if is_ldst {
                    let size = (insn >> 30) & 3;
                    let simd = (insn >> 26) & 1 == 1;
                    let shift = if simd {
                        (((insn >> 23) & 1) << 2) | size
                    } else {
                        size
                    };
                    off >> shift
                } else {
                    off
                };
                output.write_le(bald_aarch64_encoding::patch_field(insn, 10, 12, scaled));
            }
            ARM64_RELOC_POINTER_TO_GOT => {
                // The value of the GOT slot itself: pc-relative 32-bit (used in
                // exception/RTTI tables) or an absolute 64-bit pointer. `target`
                // is already the GOT slot address for imports.
                if r.pcrel() {
                    let v = s as i64 - p as i64;
                    check_i32(v).map_err(|_| {
                        anyhow::anyhow!("{}: POINTER_TO_GOT out of range", obj.name)
                    })?;
                    relocation_field32(out, field, &obj.name)?.write_le(v as u32);
                } else {
                    relocation_field(out, field, 8, &obj.name)?.write(s);
                }
            }
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: unsupported arm64 reloc type {other}",
                    obj.name
                )));
            }
        }
        idx += 1;
    }
    Ok(())
}

pub fn apply_relocs_x86_64(
    out: &mut [u8],
    context: &RelocContext<'_>,
    oi: ObjectId,
    si: InputSectionId,
    pl: Placement,
) -> Result<()> {
    let out_secs = context.out_secs;
    let placements = context.placements;
    let objects = context.objects;
    let object_names = context.object_names;
    let globals = context.globals;
    let imports = context.imports;
    let target_context = RelocTargetContext {
        out_secs,
        placements,
        objects,
        object_names,
        globals,
        demangle: context.demangle,
    };
    let obj = &objects[oi.index()];
    let sec = &obj.sections[si.index()];
    let out_base = out_secs[pl.out_sec.index()].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec.index()].addr + pl.offset;
    // File order, for the pairing reason documented in apply_relocs_arm64.
    let relocs = &sec.relocs;

    let mut idx = 0;
    while idx < relocs.len() {
        let r = relocs[idx];
        let rtype = r.r_type();
        let field = (out_base as i64 + r.r_address as i64) as usize;

        // SUBTRACTOR pair (SUBTRACTOR from, then UNSIGNED to): to - from.
        if rtype == X86_64_RELOC_SUBTRACTOR {
            let r2 = *relocs
                .get(idx + 1)
                .context("X86_64_RELOC_SUBTRACTOR without its paired relocation")?;
            let from = reloc_target(&target_context, oi, r)?;
            let to = if sec.sectname == "__eh_frame" {
                own_reloc_target(&target_context, oi, r2)?
            } else {
                reloc_target(&target_context, oi, r2)?
            };
            let w = r.field_width();
            let mut output = relocation_field(out, field, w, &obj.name)?;
            let addend = output.read_signed();
            let value = to as i64 - from as i64 + addend;
            output.write_signed(value);
            idx += 2;
            continue;
        }

        // Imports: a call goes through a stub, a GOT load through a GOT slot,
        // a bare pointer is bound by dyld (left for the bind).
        let external_symbol_id = r.is_extern().then(|| SymbolId::from_raw(r.symbolnum()));
        let import_name = if let Some(symbol_id) = external_symbol_id {
            let sym = &obj.symbols[symbol_id.index()];
            (!sym.is_defined_sect())
                .then(|| object_names.get(InputSymbolId::new(oi, symbol_id)))
                .filter(|name| imports.names.contains(name))
        } else {
            None
        };
        let mut import_target = match (import_name, rtype) {
            (Some(n), X86_64_RELOC_BRANCH) => Some(imports.stub[&n]),
            (Some(n), X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT) => Some(imports.got[&n]),
            (Some(_), X86_64_RELOC_UNSIGNED) => {
                idx += 1;
                continue; // bound by dyld
            }
            _ => None,
        };
        // A GOT relocation against a symbol DEFINED in this image resolves to
        // its local GOT slot (see Imports::local_got and the arm64 twin of
        // this in apply_relocs_arm64) — the C++ LSDA type table case.
        if import_target.is_none()
            && let Some(symbol_id) = external_symbol_id
            && matches!(rtype, X86_64_RELOC_GOT | X86_64_RELOC_GOT_LOAD)
        {
            import_target = imports
                .local_got
                .get(&object_names.get(InputSymbolId::new(oi, symbol_id)))
                .copied();
        }
        // TLV reference resolves to the descriptor's __thread_ptrs slot.
        if rtype == X86_64_RELOC_TLV
            && let Some(symbol_id) = external_symbol_id
        {
            import_target = imports
                .tlv
                .get(&object_names.get(InputSymbolId::new(oi, symbol_id)))
                .copied();
        }

        match rtype {
            X86_64_RELOC_UNSIGNED => {
                let w = r.field_width();
                let s = reloc_target(&target_context, oi, r)?;
                let mut output = relocation_field(out, field, w, &obj.name)?;
                // Non-extern fields hold the target's in-object address; rebase.
                let implicit = if r.is_extern() {
                    output.read() // extern: addend is in the field
                } else {
                    output.read().wrapping_sub(section_in_addr(objects, oi, r))
                };
                output.write(s.wrapping_add(implicit));
            }
            X86_64_RELOC_BRANCH
            | X86_64_RELOC_SIGNED
            | X86_64_RELOC_SIGNED_1
            | X86_64_RELOC_SIGNED_2
            | X86_64_RELOC_SIGNED_4
            | X86_64_RELOC_GOT
            | X86_64_RELOC_GOT_LOAD
            | X86_64_RELOC_TLV => {
                // PC-relative 32-bit. The addend lives in the field; the program
                // counter is the address just past the field plus any trailing
                // immediate bytes (SIGNED_1/2/4).
                let extra = match rtype {
                    X86_64_RELOC_SIGNED_1 => 1i64,
                    X86_64_RELOC_SIGNED_2 => 2,
                    X86_64_RELOC_SIGNED_4 => 4,
                    _ => 0,
                };
                let mut output = relocation_field32(out, field, &obj.name)?;
                let addend = i64::from(output.read_signed_le());
                let next_pc_out = out_addr as i64 + r.r_address as i64 + 4 + extra;
                let value = if let Some(t) = import_target {
                    t as i64 + addend - next_pc_out
                } else if r.is_extern() {
                    let s = reloc_target(&target_context, oi, r)?;
                    s as i64 + addend - next_pc_out
                } else {
                    // Non-extern: the field holds a relative displacement built
                    // from in-object addresses; rebase both ends.
                    let next_pc_in = sec.addr as i64 + r.r_address as i64 + 4 + extra;
                    let target_in = addend + next_pc_in;
                    let sec_base = section_in_addr(objects, oi, r) as i64;
                    let sec_out = reloc_target(&target_context, oi, r)? as i64;
                    let target_out = sec_out + (target_in - sec_base);
                    target_out - next_pc_out
                };
                check_i32(value).map_err(|_| {
                    anyhow::anyhow!("{}: x86-64 pc-relative relocation out of range", obj.name)
                })?;
                output.write_le(value as u32);
            }
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: unsupported x86-64 reloc type {other}",
                    obj.name
                )));
            }
        }
        idx += 1;
    }
    Ok(())
}
