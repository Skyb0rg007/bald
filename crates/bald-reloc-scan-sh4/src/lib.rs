//! SH-4 relocation demand scan, following mold's `scan_relocations` for sh4.
//!
//! SH-4 PIC code addresses everything relative to the GOT (`r12` holds
//! `_GLOBAL_OFFSET_TABLE_`, the start of `.got`), so the relocation set is
//! small and nothing is relaxed: a general-dynamic access stays one in an
//! executable, and a GOT load stays a GOT load. Anything outside the set
//! mold implements is refused by name.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_sh4::{
    R_SH_DIR32, R_SH_GOT32, R_SH_GOTOFF, R_SH_GOTPC, R_SH_NONE, R_SH_PLT32, R_SH_REL32,
    R_SH_TLS_GD_32, R_SH_TLS_IE_32, R_SH_TLS_LD_32, R_SH_TLS_LDO_32, R_SH_TLS_LE_32, rtype_name,
};
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{ScanInputs, ScanResult, scan_eh_frame_absolute};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{FileCx, Ifunc, RelocScan, Site, scan_file};

/// What each allocated SH-4 relocation needs from the link: a GOT slot, a
/// PLT entry, a dynamic relocation. `pic` is a PIE or a shared library.
pub fn scan_file_sh4(
    context: &ScanInputs<'_>,
    pic: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    scan_file(&mut Sh4 { pic }, &context.common, file_idx, obj, placements)
}

struct Sh4 {
    pic: bool,
}

#[cold]
fn refuse(cx: &FileCx<'_>, rtype: u32, what: &str) -> anyhow::Error {
    bald_error::unsupported(format!("{}: {} {what}", cx.obj.name, rtype_name(rtype)))
}

impl RelocScan for Sh4 {
    type Class = u32;
    type Section<'a> = ();

    const DEBUG: bool = true;
    // mold: "GNU ifunc symbol is not supported on sh4". glibc's SH loader
    // has no IRELATIVE either.
    const IFUNC: Ifunc = Ifunc::Refuse("sh4");

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &[Rela]) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        if !alloc {
            // Debug data holds addresses and DTP offsets, nothing else.
            return match rtype {
                R_SH_NONE | R_SH_DIR32 | R_SH_TLS_LDO_32 => Ok(None),
                _ => Err(refuse(cx, rtype, "is not valid in a non-allocated section")),
            };
        }
        Ok(Some(rtype))
    }

    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == R_SH_DIR32
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        match rtype {
            R_SH_NONE | R_SH_GOTPC | R_SH_TLS_LDO_32 => {}
            // Relative to the GOT or the PC, both of which move with a PIC
            // image: an absolute symbol is out of their reach there. Mold
            // refuses REL32 (GNU ld writes the load address plus the
            // value); the GOT-relative form and a call bound here fail the
            // same way, and lld refuses those on the targets it has.
            R_SH_GOTOFF => s.not_absolute(rtype_name)?,
            // A word-sized address: RELATIVE in a PIC image, symbolic for
            // an import, or — in a position-dependent executable, which
            // can supply the address itself — a canonical PLT or a copy
            // relocation (mold's absrel table).
            R_SH_DIR32 => {
                if let Some(g) = s.dso().filter(|_| !self.pic) {
                    out.import(g, ImportKind::Direct);
                    out.import(g, ImportKind::AbsRef);
                } else {
                    out.absolute_word(s);
                }
            }
            R_SH_REL32 => {
                s.not_absolute(rtype_name)?;
                out.import_if(s.dso().filter(|_| !shared), ImportKind::Direct);
            }
            R_SH_PLT32 => {
                s.not_absolute(rtype_name)?;
                out.call(s);
            }
            R_SH_GOT32 => out.got_address(s),
            R_SH_TLS_IE_32 => out.tp_offset(s),
            R_SH_TLS_GD_32 => out.tls_index(s),
            R_SH_TLS_LD_32 => out.got.push(GotEntry::TlsLdIndex),
            R_SH_TLS_LE_32 if shared => {
                return Err(anyhow::anyhow!(
                    "{}: relocation R_SH_TLS_LE_32 against `{}` can not be used when \
                     making a shared object; recompile with -fPIC",
                    s.cx.obj.name,
                    s.symbol_name()
                ));
            }
            R_SH_TLS_LE_32 => {}
            other => return Err(refuse(s.cx, other, "is not supported on sh4")),
        }
        Ok(0)
    }

    #[inline]
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame_absolute(
            cx.common,
            self.pic,
            cx.obj,
            cx.file,
            shndx,
            R_SH_DIR32,
            &mut out.imports,
        )
    }
}
