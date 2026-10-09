//! i386 relocation demand scan.

use anyhow::Result;
use bald_elf::{
    R_386_8, R_386_16, R_386_32, R_386_32PLT, R_386_GOT32, R_386_GOT32X, R_386_GOTOFF, R_386_GOTPC,
    R_386_NONE, R_386_PC8, R_386_PC16, R_386_PC32, R_386_PLT32, R_386_SIZE32, R_386_TLS_GD,
    R_386_TLS_GD_32, R_386_TLS_GD_CALL, R_386_TLS_GD_POP, R_386_TLS_GD_PUSH, R_386_TLS_GOTIE,
    R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32, R_386_TLS_LDM_CALL,
    R_386_TLS_LDM_POP, R_386_TLS_LDM_PUSH, R_386_TLS_LDO_32, R_386_TLS_LE, R_386_TLS_LE_32,
};
use bald_elf_abi::Rela;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{ScanInputs, ScanResult};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{FileCx, Ifunc, RelocScan, Site, scan_file};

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
    scan_file(&mut I386, &context.common, file_idx, obj, placements)
}

struct I386;

impl RelocScan for I386 {
    type Class = u32;
    type Section<'a> = ();

    const DEBUG: bool = true;
    // A reference to an STT_GNU_IFUNC symbol resolves to a canonical .iplt
    // stub whose .igot slot the resolver fills.
    const IFUNC: Ifunc = Ifunc::CollectAllocated;

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &[Rela]) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify(&self, _: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        Ok(Some(rtype))
    }

    /// An absolute address baked into allocated data: base-relative in a
    /// PIC image (R_386_RELATIVE), symbolic when it names an import.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == R_386_32
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        match rtype {
            R_386_NONE | R_386_GOTPC | R_386_TLS_LE | R_386_TLS_LE_32 | R_386_TLS_LDO_32 => {}
            R_386_SIZE32 => out.size_word(s),
            // Relative to the PC, or to the GOT, which moves with the image
            // the same way. A PIC image cannot reach an absolute symbol
            // like this, nor a shared library a preemptible one (lld
            // refuses both, even in writable data where it could emit a
            // dynamic R_386_PC32); an executable gets a canonical PLT or a
            // copy for an import.
            R_386_PC32 | R_386_PC16 | R_386_PC8 | R_386_GOTOFF => {
                out.pc_relative(s, bald_elf_i386::rtype_name)?;
            }
            // A direct absolute reference to an import from an executable:
            // the linker supplies the address out of its own image — a
            // canonical PLT for a function, a copy relocation for data —
            // exactly as it does on x86-64.
            R_386_32 | R_386_16 | R_386_8 => {
                if let Some(g) = s.dso().filter(|_| !shared) {
                    out.import(g, ImportKind::Direct);
                    if rtype == R_386_32 {
                        out.import(g, ImportKind::AbsRef);
                    }
                } else if shared && rtype == R_386_32 {
                    out.absolute_word(s);
                }
            }
            // A call through the PLT: an import, or an export of this
            // library that the loader may interpose.
            R_386_PLT32 => {
                s.not_absolute(bald_elf_i386::rtype_name)?;
                out.call(s);
            }
            R_386_32PLT => out.call(s),
            // Without a base register (`movl foo@GOT, %eax`) the field is
            // the slot's absolute address, which a PIC image does not have.
            R_386_GOT32 | R_386_GOT32X => {
                if s.cx.common.pic
                    && !bald_elf_i386::got32_has_base(s.section_bytes()?, s.rela.r_offset)
                {
                    return Err(bald_reloc_scan::pic_error(
                        bald_elf_i386::rtype_name,
                        s.cx.obj,
                        rtype,
                        s.si(),
                        "without a base register cannot be used in a position-independent output",
                    ));
                }
                out.got_address(s)
            }
            // Initial-exec: a GOT slot holding the TP-relative offset,
            // filled by the loader for an imported thread-local.
            R_386_TLS_IE | R_386_TLS_IE_32 | R_386_TLS_GOTIE => out.tp_offset(s),
            // General dynamic: a two-word tls_index the loader fills,
            // read by __tls_get_addr.
            // An executable relaxes a local thread-local's sequence (and
            // any LD sequence) to local-exec: no slot, no call — and the
            // `___tls_get_addr` call that follows is gone.
            R_386_TLS_GD | R_386_TLS_LDM
                if !shared
                    && (rtype == R_386_TLS_LDM || s.interposable().is_none())
                    && bald_i386_tls::relaxable(s.section_bytes()?, s.relas, s.index).is_some() =>
            {
                return Ok(1);
            }
            R_386_TLS_GD | R_386_TLS_GD_32 => out.tls_index(s),
            // Local dynamic: one tls_index for the module.
            R_386_TLS_LDM | R_386_TLS_LDM_32 => out.got.push(GotEntry::TlsLdIndex),
            // The pieces of the GD/LD call sequences that carry no value
            // of their own.
            R_386_TLS_GD_PUSH | R_386_TLS_GD_CALL | R_386_TLS_GD_POP | R_386_TLS_LDM_PUSH
            | R_386_TLS_LDM_CALL | R_386_TLS_LDM_POP => {}
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not implemented for i386",
                    s.cx.obj.name,
                    bald_elf_i386::rtype_name(other)
                )));
            }
        }
        Ok(0)
    }
}
