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
use bald_elf_m68k::{GOT_SYMBOL, Op, R_68K_32, R_68K_NONE, R_68K_PC32, R_68K_TLS_LDO32, classify, rtype_name};
use bald_got_types::GotEntry;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_UNDEFINED_WEAK, ScanInputs, ScanResult, pic_error};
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
    scan_file(&mut M68k { pic }, &context.common, file_idx, obj, placements)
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
    fn section(&self, _: &FileCx<'_>, _: usize, _: &Relocations<'_>) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify<const IFUNCS: bool>(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<(Op, usize)>> {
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
    fn scan(&mut self, (op, width): (Op, usize), s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        out.narrow_got |= matches!(op, Op::GotPc | Op::GotOff | Op::TlsGd | Op::TlsLdm | Op::TlsIe) && width < 4;
        match op {
            // A word-sized address: RELATIVE in a PIC image, symbolic for
            // an import, or — in a position-dependent executable's
            // read-only data, which no dynamic relocation may write — a
            // canonical PLT or a copy relocation.
            Op::Abs => {
                if width == 4 {
                    if self.pic {
                        out.absolute_word(s);
                    } else {
                        out.absolute_word_or_canonical(s);
                    }
                } else if self.pic
                    && let Some(global) = s.interposable()
                {
                    out.loader_word(s, global);
                } else {
                    out.absolute_field(s, self.pic, rtype_name)?;
                }
            }
            Op::Pc => {
                if width == 4 && self.pic && !shared && !s.cx.common.lld && s.flags() & GF_UNDEFINED_WEAK != 0 {
                    if let Some(global) = s.interposable() {
                        out.loader_word(s, global);
                    }
                } else {
                    out.pc_relative(s, rtype_name)?;
                }
            }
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
            Op::TlsLe => s.local_exec(rtype_name)?,
            Op::TlsLdo => s.module_tls_offset(|| rtype_name(s.rtype()))?,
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

/// Revisit only m68k inputs, after scan has identified the surviving GOT.
/// Cache each allocated slot's narrowest reference once, then stable-bucket
/// the finished table; wide-only links keep their existing order unchanged.
#[cold]
#[expect(clippy::wildcard_enum_match_arm, reason = "only GOT operations constrain slot ordering")]
pub fn arrange_got(
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    got: &mut bald_got_types::GotTable,
    live: impl Fn(usize, usize) -> bool,
) -> Result<()> {
    use bald_got_types::GotTarget;
    let mut widths = rustc_hash::FxHashMap::<GotEntry, u8>::default();
    for (file, object) in files.iter().enumerate() {
        for section in 0..object.sections.len() {
            if !live(file, section) {
                continue;
            }
            for relocation in object.relas_for(section)? {
                let Some((op, width @ (1 | 2))) = classify(relocation.rtype()) else { continue };
                let symbol = relocation.sym() as usize;
                let target = if symbol < object.first_global {
                    GotTarget::Local(
                        FileId::from_usize_unchecked(file),
                        bald_input_types::SymbolId::from_u32(relocation.sym()),
                    )
                } else {
                    GotTarget::Global(resolution.file_globals[file][symbol - object.first_global])
                };
                let entry = match op {
                    Op::GotPc if object.sym_name(&object.symbols[symbol]) == GOT_SYMBOL => continue,
                    Op::GotPc | Op::GotOff => GotEntry::Addr(target),
                    Op::TlsGd => GotEntry::TlsIndex(target),
                    Op::TlsLdm => GotEntry::TlsLdIndex,
                    Op::TlsIe => GotEntry::TpOff(target),
                    _ => continue,
                };
                if got.get(&entry).is_some() {
                    widths
                        .entry(entry)
                        .and_modify(|current| *current = (*current).min(width as u8))
                        .or_insert(width as u8);
                }
            }
        }
    }
    if !widths.is_empty() {
        got.arrange_m68k(|entry| widths.get(&entry).copied().unwrap_or(4));
    }
    Ok(())
}
