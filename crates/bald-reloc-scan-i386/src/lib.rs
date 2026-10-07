//! i386 relocation demand scan.

use anyhow::Result;
use bald_elf::{
    R_386_8, R_386_16, R_386_32, R_386_32PLT, R_386_GOT32, R_386_GOT32X, R_386_GOTOFF, R_386_GOTPC,
    R_386_NONE, R_386_PC8, R_386_PC16, R_386_PC32, R_386_PLT32, R_386_SIZE32, R_386_TLS_GD,
    R_386_TLS_GD_32, R_386_TLS_GD_CALL, R_386_TLS_GD_POP, R_386_TLS_GD_PUSH, R_386_TLS_GOTIE,
    R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32, R_386_TLS_LDM_CALL,
    R_386_TLS_LDM_POP, R_386_TLS_LDM_PUSH, R_386_TLS_LDO_32, R_386_TLS_LE, R_386_TLS_LE_32,
};
use bald_input_types::{FileId, ObjectFile, SectionRelocationId};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult, ifunc_target,
    relocation_symbol, scanned_sections, target_of, with_flag,
};

/// i386 relocation scan: what each relocation needs from the link — a GOT
/// slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
/// every type bald's 32-bit target does not carry out.
///
/// The refusal is the point. A relocation type this pass lets through is a
/// relocation the writer has to get right, and an i386 image with a
/// mis-applied GOT reference is a program that runs until it does not.
pub fn scan_file_i386(
    context: &ScanInputs<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanCommonInputs {
        resolution,
        section_flags: sec_flags,
        global_flags: gflags,
        shared,
        has_ifuncs,
    } = context.common;
    let mut keys = Vec::new();
    let mut itargets = Vec::new();
    let mut imports = Vec::new();
    let mut abs64 = Vec::new();
    for (shndx, alloc) in scanned_sections(placements, sec_flags) {
        let relas = obj.relas_for(shndx)?;
        let mut skip_call = false;
        for (ri, rela) in relas.iter().enumerate() {
            // The `___tls_get_addr` call of a sequence relaxed below is gone.
            if std::mem::take(&mut skip_call) {
                continue;
            }
            let rtype = rela.rtype();
            // An absolute address baked into allocated data: base-relative in
            // a PIC image (R_386_RELATIVE), symbolic when it names an import.
            if alloc && rtype == R_386_32 {
                abs64.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
            }
            let (_, target, gidx) = relocation_symbol(resolution, file_idx, obj, rela);
            let dso = with_flag(gflags, gidx, GF_DYNAMIC);
            let interposable = with_flag(gflags, gidx, GF_INTERPOSABLE);
            // A reference to an STT_GNU_IFUNC symbol resolves to a canonical
            // .iplt stub whose .igot slot the resolver fills.
            if has_ifuncs
                && alloc
                && let Some(t) = ifunc_target(obj, gflags, gidx, target)
            {
                itargets.push(t);
            }
            match rtype {
                R_386_NONE | R_386_GOTPC | R_386_GOTOFF | R_386_SIZE32 | R_386_TLS_LE
                | R_386_TLS_LE_32 | R_386_TLS_LDO_32 => {}
                // A direct absolute or PC-relative reference to an import
                // from an executable: the linker supplies the address out of
                // its own image — a canonical PLT for a function, a copy
                // relocation for data — exactly as it does on x86-64.
                R_386_32 | R_386_16 | R_386_8 | R_386_PC32 | R_386_PC16 | R_386_PC8 => {
                    if let Some(g) = dso.filter(|_| !shared) {
                        imports.push((g, ImportKind::Direct));
                        if rtype == R_386_32 {
                            imports.push((g, ImportKind::AbsRef));
                        }
                    } else if shared
                        && rtype == R_386_32
                        && let Some(g) = interposable
                    {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // A call through the PLT: an import, or an export of this
                // library that the loader may interpose.
                R_386_PLT32 | R_386_32PLT => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                R_386_GOT32 | R_386_GOT32X => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                // Initial-exec: a GOT slot holding the TP-relative offset,
                // filled by the loader for an imported thread-local.
                R_386_TLS_IE | R_386_TLS_IE_32 | R_386_TLS_GOTIE => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // General dynamic: a two-word tls_index the loader fills,
                // read by __tls_get_addr.
                // An executable relaxes a local thread-local's sequence (and
                // any LD sequence) to local-exec: no slot, no call.
                R_386_TLS_GD | R_386_TLS_LDM
                    if !shared
                        && (rtype == R_386_TLS_LDM || interposable.is_none())
                        && bald_i386_tls::relaxable(obj.section_bytes(shndx)?, relas, ri)
                            .is_some() =>
                {
                    skip_call = true;
                }
                R_386_TLS_GD | R_386_TLS_GD_32 => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // Local dynamic: one tls_index for the module.
                R_386_TLS_LDM | R_386_TLS_LDM_32 => keys.push(GotEntry::TlsLdIndex),
                // The pieces of the GD/LD call sequences that carry no value
                // of their own.
                R_386_TLS_GD_PUSH | R_386_TLS_GD_CALL | R_386_TLS_GD_POP | R_386_TLS_LDM_PUSH
                | R_386_TLS_LDM_CALL | R_386_TLS_LDM_POP => {}
                other => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} is not implemented for i386",
                        obj.name,
                        bald_elf_i386::rtype_name(other)
                    )));
                }
            }
        }
    }
    Ok(ScanResult::deduped_from(keys, itargets, imports, abs64))
}
