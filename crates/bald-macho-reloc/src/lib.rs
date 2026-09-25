//! Mach-O relocation application for arm64 and x86-64, plus the
//! address-resolution helpers the unwind and link crates share.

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

use bald_macho_loh::*;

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
    let in_addr = sec.addr;
    let out_base = out_secs[pl.out_sec.index()].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec.index()].addr + pl.offset;

    // ARM64_RELOC_ADDEND carries an explicit addend for the *next* relocation.
    let mut pending_addend: i64 = 0;

    // Process in FILE order — do not reverse.
    //
    // The array is emitted descending by address, and an earlier version
    // reversed it to walk addresses upward. That silently broke every PAIRED
    // relocation, because a pair's pseudo-entry comes first *in array order*,
    // not at a lower address. A real rustc object has
    //
    //     [136] addr=0xe14c ADDEND(1560)
    //     [137] addr=0xe14c PAGEOFF12     <- the entry the addend belongs to
    //
    // and after reversing, the PAGEOFF12 is seen before its ADDEND: the addend
    // lands on whatever relocation follows, or is dropped. SUBTRACTOR/UNSIGNED
    // pairs break the same way, which is how this surfaced — "SUBTRACTOR
    // without its paired relocation" when such a pair sat at the end. Nothing
    // else depends on address order: each relocation patches its own site.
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
            // The pair's addend lives IN the field, and dropping it is not a
            // rounding error — it is usually the whole distance. An FDE's
            // pc_begin is `func - .`, which the assembler emits against the
            // section-start label with the field holding -(offset of the field
            // within the section):
            //
            //   SUBTRACTOR ltmp6 (0x3c8)  UNSIGNED ___rust_try (0x1a0)  field -0x168
            //   value = (0x1a0 - 0x3c8) + (-0x168) = -0x390 = 0x1a0 - (0x3c8+0x168)
            //
            // Ignoring it left every FDE pointing at some other address: only
            // 20 of 1406 pc_begin values in a Rust link landed on a function,
            // against 1406 of 1406 for ld64.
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
        // Without this the relocation resolved to the symbol itself, which is a
        // different thing entirely: the consumer indirects through what it is
        // given, so it read the symbol's first word instead of its address.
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
        // the target, not by offsetting the symbol's own address. With
        // sections cut into atoms those are different answers whenever the
        // addend reaches past the symbol's piece — see `addr_in_object`. This
        // has to cover EVERY relocation kind: an `adrp`/`add` pair carries its
        // addend in ARM64_RELOC_ADDEND, so handling only UNSIGNED leaves the
        // common case wrong.
        let mut s = (target as i64 + addend) as u64;
        if addend != 0
            && let Some(symbol_id) = external_symbol_id
            && let Some(sym) = obj.symbols.get(symbol_id.index())
            && sym.is_defined_sect()
            && !(sym.is_weak_def() && sym.is_ext())
        {
            let want = (sym.n_value as i64 + addend) as u64;
            if let Some(a) = context
                .sections
                .addr_in_object(out_secs, placements, oi, want)
            {
                s = a;
            }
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
                // The addend is IMPLICIT — Mach-O keeps it in the field, not
                // in the relocation — and that is true of extern relocations
                // too, which this used to treat as always zero.
                //
                // The assembler wrote `target's in-object address + addend`.
                // Subtracting what the target was in the object leaves the
                // addend, which is then added to the linked address. For a
                // section-based relocation that baseline is the section's
                // address; for a symbol it is the symbol's value.
                //
                // Losing it is not a rounding error. Swift class metadata
                // stores its rodata pointer as `rodata + 2`, the low bit being
                // SWIFT_CLASS_IS_SWIFT_MASK — the flag that tells the runtime
                // this is a Swift class at all. Dropping the +2 left every
                // Swift class looking like a plain Objective-C one:
                // `type(of:)` reported the mangled ObjC name (`_TtC1r6Widget`
                // instead of `Widget`) and every dynamic cast to a protocol
                // returned nil, with no diagnostic anywhere.
                // The two relocation kinds store it differently. A SECTION
                // based one holds the target's in-object ADDRESS, so the
                // section's own address has to come off to leave the addend.
                // An EXTERN one names a symbol and holds the addend on its
                // own, with nothing to subtract.
                let baseline = if r.is_extern() {
                    0
                } else {
                    section_in_addr(objects, oi, r)
                };
                let mut output = relocation_field(out, field, r.field_width(), &obj.name)?;
                let implicit = output.read().wrapping_sub(baseline);
                // Same rule as above, for the addend UNSIGNED keeps in its
                // field rather than in a companion relocation.
                let mut v = s.wrapping_add(implicit);
                if implicit != 0
                    && let Some(symbol_id) = external_symbol_id
                    && let Some(sym) = obj.symbols.get(symbol_id.index())
                    && sym.is_defined_sect()
                    && !(sym.is_weak_def() && sym.is_ext())
                {
                    let want = sym.n_value.wrapping_add(implicit);
                    if let Some(a) = context
                        .sections
                        .addr_in_object(out_secs, placements, oi, want)
                    {
                        v = a;
                    }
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
                // SIMD&FP forms (V, bit 26) extend it with opc<1> (bit 23):
                // a 128-bit `ldr q` encodes size = 00 with opc<1> = 1, so
                // reading the size field on its own yields a shift of 0 and the
                // byte offset is written unscaled — the hardware then multiplies
                // it by 16. That put a 16-byte-aligned constant load 15/16ths of
                // the way past its target, landing in whatever follows:
                //
                //   ldr q0, [x8, #0x5d00]   for a literal at page + 0x5d0
                //
                // which read a hole between __unwind_info and __DATA as if it
                // were a vector constant, so `(0..5).map(|x| x * x)` collected
                // [0, 0, 0, 0, 16].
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
        let _ = in_addr;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn far_direct_address_uses_adrp_add() {
        let pc = 0x1_0000_0400;
        let target = 0x1_0030_0abc;
        assert!(encode_adr(pc, target, 8).is_none());
        let (adrp, add) = encode_adrp_add(pc, target, 8).unwrap();
        assert_eq!(
            adrp_page(adrp, pc).unwrap() + u64::from((add >> 10) & 0xfff),
            target
        );
        assert_eq!(adrp & 31, 8);
        assert_eq!((add >> 5) & 31, 8);
        assert_eq!(add & 31, 8);
    }

    #[test]
    fn mismatched_adrp_add_registers_are_not_relaxed() {
        let adrp_x10 = 0x9000_000a;
        let add_x8_x10 = 0x9100_0000 | (10 << 5) | 8;
        assert!(adrp_add_target(adrp_x10, 0x1_0000_0000, add_x8_x10).is_none());

        let store_w0_x8 = 0xb900_0100;
        let folded = fold_pageoff_into_memory(store_w0_x8, 0x1_0000_0004, false).unwrap();
        assert_eq!((folded >> 10) & 0xfff, 1);
    }

    #[test]
    fn relocation_fields_reject_truncated_output() {
        let mut output = [0u8; 7];
        let error = relocation_field(&mut output, 2, 8, "sample.o")
            .err()
            .unwrap();
        assert!(error.to_string().contains("outside the output"), "{error}");
    }
}
