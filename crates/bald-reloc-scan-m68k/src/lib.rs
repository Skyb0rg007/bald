//! m68k relocation demand scan, following mold's `scan_relocations` for
//! m68k.
//!
//! m68k code is position-independent without much help: it has PC-relative
//! addressing, and PIC code keeps `_GLOBAL_OFFSET_TABLE_` (the start of
//! `.got`) in `%a5` and names slots by their offset from it. Nothing is
//! relaxed — neither mold nor GNU ld rewrites m68k code — so a
//! general-dynamic access stays one even in a static executable, where the
//! GOT pair says module 1. Anything outside the set is refused by name.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_m68k::{
    GOT_SYMBOL, Op, R_68K_32, R_68K_NONE, R_68K_PC32, R_68K_TLS_LDO32, classify, rtype_name,
};
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{ScanInputs, ScanResult, pic_error};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, Ifunc, RelocScan, Site, scan_eh_frame, scan_file};

/// What each allocated m68k relocation needs from the link: a GOT slot, a
/// PLT entry, a dynamic relocation. `pie` is a position-independent
/// executable; `shared` (from `context`) a shared library.
pub fn scan_file_m68k(
    context: &ScanInputs<'_>,
    pie: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let pic = pie || context.common.shared;
    scan_file(
        &mut M68k { pic },
        &context.common,
        file_idx,
        obj,
        placements,
    )
}

struct M68k {
    pic: bool,
}

#[cold]
fn refuse(cx: &FileCx<'_>, rtype: u32, what: &str) -> anyhow::Error {
    bald_error::unsupported(format!("{}: {} {what}", cx.obj.name, rtype_name(rtype)))
}

impl RelocScan for M68k {
    type Class = (Op, usize);
    type Section<'a> = ();

    const DEBUG: bool = true;
    // mold: "GNU ifunc symbol is not supported on m68k". The psABI has no
    // IRELATIVE for a loader to run a resolver with.
    const IFUNC: Ifunc = Ifunc::Refuse("m68k");

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &[Rela]) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<(Op, usize)>> {
        let rtype = rela.rtype();
        if rtype == R_68K_NONE {
            return Ok(None);
        }
        if !alloc {
            // Debug data holds addresses and DTP offsets, nothing else.
            return match rtype {
                R_68K_32 | R_68K_TLS_LDO32 => Ok(None),
                _ => Err(refuse(cx, rtype, "is not valid in a non-allocated section")),
            };
        }
        match classify(rtype) {
            Some(class) => Ok(Some(class)),
            None => Err(refuse(cx, rtype, "is not supported on m68k")),
        }
    }

    #[inline(always)]
    fn absolute(&self, class: (Op, usize)) -> bool {
        matches!(class, (Op::Abs, 4))
    }

    #[inline(always)]
    fn scan(
        &mut self,
        (op, width): (Op, usize),
        s: &Site<'_>,
        _: &mut (),
        out: &mut Demands,
    ) -> Result<usize> {
        let shared = s.shared();
        match op {
            // A word-sized address: RELATIVE in a PIC image, symbolic for
            // an import, or — in a position-dependent executable, which
            // can supply the address itself — a canonical PLT or a copy
            // relocation (mold's absrel table).
            Op::Abs if width == 4 => {
                if let Some(g) = s.dso().filter(|_| !self.pic) {
                    out.import(g, ImportKind::Direct);
                    out.import(g, ImportKind::AbsRef);
                } else {
                    out.absolute_word(s);
                }
            }
            Op::Abs => out.absolute_field(s, self.pic, rtype_name)?,
            Op::Pc => out.pc_relative(s, rtype_name)?,
            // The GOT's own address, PC-relative: no slot.
            Op::GotPc if s.cx.obj.sym_name(&s.cx.obj.symbols[s.si()]) == GOT_SYMBOL => {}
            Op::GotPc | Op::GotOff => out.got_address(s),
            Op::Plt | Op::PltOff => out.call(s),
            Op::TlsGd => out.tls_index(s),
            Op::TlsLdm => out.got.push(GotEntry::TlsLdIndex),
            Op::TlsIe => out.tp_offset(s),
            Op::TlsLe if shared => {
                return Err(pic_error(
                    rtype_name,
                    s.cx.obj,
                    s.rtype(),
                    s.si(),
                    "cannot be used when making a shared object",
                ));
            }
            Op::TlsLdo | Op::TlsLe => {}
        }
        Ok(0)
    }

    #[inline]
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match rtype {
            R_68K_32 => EhField::Absolute,
            R_68K_PC32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}
