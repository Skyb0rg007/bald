//! SH-4 relocation demand scan, following mold's `scan_relocations` for sh4.
//!
//! SH-4 PIC code addresses everything relative to the GOT (`r12` holds
//! `_GLOBAL_OFFSET_TABLE_`, the start of `.got`), so the relocation set is
//! small and nothing is relaxed: a general-dynamic access stays one in an
//! executable, and a GOT load stays a GOT load. Anything outside the set
//! mold implements is refused by name, except the assembler relaxation
//! markers and short PC-relative forms used by `gcc -mrelax`.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_sh4::{
    R_SH_DIR8WPL, R_SH_DIR8WPN, R_SH_DIR8WPZ, R_SH_DIR32, R_SH_GOT32, R_SH_GOTOFF, R_SH_GOTPC, R_SH_IND12W, R_SH_NONE,
    R_SH_PLT32, R_SH_REL32, R_SH_TLS_GD_32, R_SH_TLS_IE_32, R_SH_TLS_LD_32, R_SH_TLS_LDO_32, R_SH_TLS_LE_32,
    relaxation_marker, rtype_name,
};
use bald_got_types::GotEntry;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_UNDEFINED_WEAK, ScanInputs, ScanResult, dynamic_pc32};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, Ifunc, RelocScan, Site, scan_eh_frame, scan_file};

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
    fn section(&self, _: &FileCx<'_>, _: usize, _: &Relocations<'_>) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify<const IFUNCS: bool>(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        if relaxation_marker(rtype) {
            return Ok(None);
        }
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
            R_SH_NONE | R_SH_GOTPC => {}
            R_SH_IND12W => {
                s.not_absolute(rtype_name)?;
                out.call(s);
            }
            R_SH_DIR8WPN | R_SH_DIR8WPL | R_SH_DIR8WPZ => out.pc_relative(s, rtype_name)?,
            R_SH_TLS_LDO_32 => s.module_tls_offset(|| rtype_name(rtype))?,
            // Relative to the GOT or the PC, both of which move with a PIC
            // image: an absolute symbol is out of their reach there, and a
            // preemptible one out of a shared library's. Mold refuses REL32
            // against either kind of data (GNU ld writes a text relocation);
            // the GOT-relative form fails the same way, and lld refuses
            // both on the targets it has. An executable gets a canonical
            // PLT or a copy for an import.
            R_SH_REL32 | R_SH_GOTOFF => {
                // A PIE's PIC PLT requires its caller's r12. It cannot be
                // a process-wide function address: a callback from a DSO
                // has that DSO's GOT in r12. GNU leaves the relative word
                // to the loader instead, including its in-place addend.
                if rtype == R_SH_REL32
                    && self.pic
                    && !shared
                    && let Some(global) = s.interposable()
                    && (dynamic_pc32(s.cx.common.resolution, global)
                        || !s.cx.common.lld && s.flags() & GF_UNDEFINED_WEAK != 0)
                {
                    out.loader_word(s, global);
                } else {
                    out.pc_relative(s, rtype_name)?;
                }
            }
            // A word-sized address: RELATIVE in a PIC image, symbolic for
            // an import, or — in a position-dependent executable's
            // read-only data, which no dynamic relocation may write — a
            // canonical PLT or a copy relocation.
            R_SH_DIR32 => {
                if self.pic {
                    out.absolute_word(s);
                } else {
                    out.absolute_word_or_canonical(s);
                }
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
            R_SH_TLS_LE_32 => s.local_exec(rtype_name)?,
            other => return Err(refuse(s.cx, other, "is not supported on sh4")),
        }
        Ok(0)
    }

    #[inline]
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match rtype {
            R_SH_DIR32 => EhField::Absolute,
            R_SH_REL32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}
