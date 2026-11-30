//! s390x relocation scan: what each relocation needs from the link — a GOT
//! slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
//! every type the s390x writer does not carry out. The classification and
//! the TLS relaxations follow mold's `arch-s390x.cc`.
//!
//! TLS relaxes in an executable: general-dynamic becomes initial-exec for a
//! thread-local the loader places and local-exec otherwise, and
//! local-dynamic becomes local-exec. That is not only an optimization: in a
//! static link `__tls_get_offset` from libc.a just aborts. The writer makes
//! the same choice from the same predicate (`bald_reloc_scan::tls_form`).

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_s390x::{
    R_390_8, R_390_12, R_390_16, R_390_20, R_390_32, R_390_GOT12, R_390_GOT16, R_390_GOT20, R_390_GOT32, R_390_GOT64,
    R_390_GOTENT, R_390_GOTOFF16, R_390_GOTOFF32, R_390_GOTOFF64, R_390_GOTPC, R_390_GOTPCDBL, R_390_GOTPLT12,
    R_390_GOTPLT16, R_390_GOTPLT20, R_390_GOTPLT32, R_390_GOTPLT64, R_390_GOTPLTENT, R_390_NONE, R_390_PC12DBL,
    R_390_PC16, R_390_PC16DBL, R_390_PC24DBL, R_390_PC32, R_390_PC32DBL, R_390_PC64, R_390_PLT12DBL, R_390_PLT16DBL,
    R_390_PLT24DBL, R_390_PLT32, R_390_PLT32DBL, R_390_PLT64, R_390_PLTOFF16, R_390_PLTOFF32, R_390_PLTOFF64,
    R_390_TLS_GD32, R_390_TLS_GD64, R_390_TLS_GDCALL, R_390_TLS_GOTIE12, R_390_TLS_GOTIE20, R_390_TLS_GOTIE32,
    R_390_TLS_GOTIE64, R_390_TLS_IE32, R_390_TLS_IE64, R_390_TLS_IEENT, R_390_TLS_LDCALL, R_390_TLS_LDM32,
    R_390_TLS_LDM64, R_390_TLS_LDO32, R_390_TLS_LDO64, R_390_TLS_LE32, R_390_TLS_LE64, R_390_TLS_LOAD, rtype_name,
};
use bald_elf_types::R_390_64;
use bald_got_types::GotEntry;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{ScanInputs, ScanResult, pic_error};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};

/// Scan one file's allocated relocations. `pie` matters only to refuse
/// absolute fields no dynamic relocation can fix up.
pub fn scan_file_s390x(
    context: &ScanInputs<'_>,
    pie: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    if context.common.no_copy_reloc && !context.common.lld {
        scan_file(&mut S390x::<true> { pie }, &context.common, file_idx, obj, placements)
    } else {
        scan_file(&mut S390x::<false> { pie }, &context.common, file_idx, obj, placements)
    }
}

/// Debug sections resolve to link-time values only; the writer refuses
/// anything there but absolute and DTP-relative fields, so the scan leaves
/// them alone.
struct S390x<const NOCOPY: bool> {
    pie: bool,
}

impl<const NOCOPY: bool> RelocScan for S390x<NOCOPY> {
    type Class = u32;
    type Section<'a> = ();

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &Relocations<'_>) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify(&self, _: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        Ok((!matches!(rtype, R_390_NONE | R_390_TLS_LOAD | R_390_TLS_GDCALL | R_390_TLS_LDCALL)).then_some(rtype))
    }

    /// The pointer-sized word: base-relative in a PIC image, symbolic
    /// against an import or a preemptible export.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == R_390_64
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        let pic = shared || self.pie;
        match rtype {
            R_390_8 | R_390_12 | R_390_16 | R_390_20 | R_390_32 | R_390_64 | R_390_PC12DBL | R_390_PC16
            | R_390_PC16DBL | R_390_PC24DBL | R_390_PC32 | R_390_PC32DBL | R_390_PC64
                if NOCOPY
                    && !pic
                    && let Some(global) = s.dso()
                    && bald_reloc_scan::nocopy_object_word(s.cx.common, global) =>
            {
                out.loader_word(s, global);
            }
            // With -z notext LLD keeps a loader-bound PC64 word, including
            // references to protected imports that cannot use a copy or PLT.
            R_390_PC64
                if s.cx.common.lld
                    && s.cx.common.notext_words
                    && let Some(global) = s.dso() =>
            {
                out.loader_word(s, global);
            }
            R_390_PC32 | R_390_PC64
                if !pic
                    && !s.cx.common.lld
                    && s.cx.obj.sections[s.shndx].sh_flags & bald_elf_types::SHF_WRITE != 0
                    && let Some(global) = s.dso()
                    && !bald_reloc_scan::dynamic_pc32(s.cx.common.resolution, global) =>
            {
                out.has_pc_relative_imports = true;
                out.loader_word(s, global);
            }
            R_390_64 => out.absolute_word_or_canonical(s),
            R_390_8 | R_390_12 | R_390_16 | R_390_20 | R_390_32 => {
                out.absolute_field(s, pic, rtype_name)?;
            }
            // `larl %rN, f` (or `f@PLT`, which GCC emits for a function's
            // address in non-PIC code) in an executable: an import needs a
            // canonical PLT entry, as GNU ld gives one, so the address
            // equals what its library sees. Direct makes the entry (or a
            // copy, for data) and AbsRef publishes it.
            R_390_PC12DBL | R_390_PC16 | R_390_PC16DBL | R_390_PC24DBL | R_390_PC32 | R_390_PC32DBL | R_390_PC64
                if !pic && let Some(g) = s.dso() =>
            {
                out.import(g, ImportKind::Direct);
                out.import(g, ImportKind::AbsRef);
            }
            R_390_PLT32DBL
                if !pic
                    && let Some(g) = s.dso()
                    && takes_address(s) =>
            {
                // A PLT address may name a protected function: keep an
                // ordinary callable entry there, as LLD does, rather than
                // rejecting it as an attempt to preempt the function.
                out.import(g, ImportKind::NotextDirect);
                out.import(g, ImportKind::AbsRef);
                out.import(g, ImportKind::PltCall);
            }
            R_390_PC64
                if pic
                    && !(s.cx.common.lld
                        && !shared
                        && s.cx.obj.sections[s.shndx].sh_flags & bald_elf_types::SHF_WRITE == 0)
                    && s.flags() & bald_reloc_scan::GF_RELAXABLE == 0
                    // LLD's PIE uses a copy or canonical PLT for read-only
                    // words under -z text; the general PC-relative arm below
                    // requests that address instead of a loader-written word.
                    && !(s.cx.common.lld
                        && !shared
                        && !s.cx.common.notext_words
                        && s.flags() & bald_reloc_scan::GF_DYNAMIC != 0
                        && s.cx.obj.sections[s.shndx].sh_flags & bald_elf_types::SHF_WRITE == 0)
                    && let Some(global) = s.interposable() =>
            {
                out.loader_word(s, global);
            }
            R_390_PC12DBL | R_390_PC16 | R_390_PC16DBL | R_390_PC24DBL | R_390_PC32 | R_390_PC32DBL | R_390_PC64 => {
                out.pc_relative(s, rtype_name)?;
                if s.cx.common.lld
                    && s.flags() & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
                    && let Some(global) = s.interposable()
                {
                    out.relaxed_imports.push(global);
                }
            }
            // Calls, and PLT-relative words.
            R_390_PLT12DBL | R_390_PLT16DBL | R_390_PLT24DBL | R_390_PLT32 | R_390_PLT32DBL | R_390_PLT64
            | R_390_PLTOFF16 | R_390_PLTOFF32 | R_390_PLTOFF64 => {
                if s.cx.common.lld {
                    s.not_absolute(rtype_name)?;
                }
                out.call(s);
            }
            // A GOT slot holding the address. mold treats the GOTPLT
            // forms as plain GOT references, and so does this.
            R_390_GOT12 | R_390_GOT16 | R_390_GOT20 | R_390_GOT32 | R_390_GOT64 | R_390_GOTPLT12 | R_390_GOTPLT16
            | R_390_GOTPLT20 | R_390_GOTPLT32 | R_390_GOTPLT64 | R_390_GOTENT | R_390_GOTPLTENT => out.got_address(s),
            // S+A-GOT needs the same binding as S+A-P: a preemptible
            // export cannot be baked in, and an executable needs a copy
            // or canonical PLT address for an import.
            R_390_GOTOFF16 | R_390_GOTOFF32 | R_390_GOTOFF64 => {
                out.pc_relative(s, rtype_name)?;
            }
            R_390_GOTPC | R_390_GOTPCDBL => {}
            // The slot's absolute address: nothing relocates it.
            R_390_TLS_IE32 | R_390_TLS_IE64 if pic && !s.cx.common.lld => {
                return Err(pic_error(
                    rtype_name,
                    s.cx.obj,
                    rtype,
                    s.si(),
                    "cannot be used in a position-independent output",
                ));
            }
            // Initial-exec: the TP offset from a GOT slot the loader
            // fills for a thread-local it places.
            R_390_TLS_GOTIE12 | R_390_TLS_GOTIE20 | R_390_TLS_GOTIE32 | R_390_TLS_GOTIE64 | R_390_TLS_IEENT => {
                tp_offset(s, out)
            }
            R_390_TLS_IE32 | R_390_TLS_IE64 => {
                tp_offset(s, out);
                if pic {
                    out.absolute.push(bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index));
                }
            }
            R_390_TLS_GD32 | R_390_TLS_GD64 => {
                if executable_tls_export(s) {
                    out.got.push(GotEntry::TpOff(s.got_target()));
                } else {
                    out.general_dynamic(s);
                }
            }
            R_390_TLS_LDM32 | R_390_TLS_LDM64 => {
                if shared {
                    out.got.push(GotEntry::TlsLdIndex);
                }
            }
            R_390_TLS_LE32 | R_390_TLS_LE64 if shared => {
                return Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), "cannot be used in a shared library"));
            }
            R_390_TLS_LE32 | R_390_TLS_LE64 => s.local_exec(rtype_name)?,
            // A local-dynamic variable's offset in its module's block. A
            // library may name an import, as GNU ld lets it (the offset is
            // then in the library's own block); an executable may not.
            R_390_TLS_LDO32 | R_390_TLS_LDO64 if !shared => {
                s.module_tls_offset(|| rtype_name(rtype))?;
            }
            R_390_TLS_LDO32 | R_390_TLS_LDO64 => {}
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not supported for s390x",
                    s.cx.obj.name,
                    rtype_name(other)
                )));
            }
        }
        Ok(0)
    }

    /// Non-PIC code names its personality routine by absolute address
    /// (`R_390_64`): an imported one needs a canonical PLT entry.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match rtype {
            R_390_64 | R_390_32 => EhField::Absolute,
            R_390_PC64 | R_390_PC32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}

/// An executable's exported TLS definition already has its dynamic symbol.
/// Its symbolic GOT slot needs no import classification or DSO demand.
#[inline(always)]
fn executable_tls_export(s: &Site<'_>) -> bool {
    !s.shared()
        && !s.cx.common.lld
        && s.flags()
            & (bald_reloc_scan::GF_INTERPOSABLE | bald_reloc_scan::GF_DYNAMIC | bald_reloc_scan::GF_UNDEFINED_WEAK)
            == bald_reloc_scan::GF_INTERPOSABLE
}

#[inline(always)]
fn tp_offset(s: &Site<'_>, out: &mut Demands) {
    if executable_tls_export(s) {
        out.got.push(GotEntry::TpOff(s.got_target()));
    } else {
        out.tp_offset(s);
    }
}

fn takes_address(s: &Site<'_>) -> bool {
    let off = s.rela.r_offset as usize;
    let Some(op) = off.checked_sub(2).and_then(|start| s.section_bytes().ok()?.get(start..off)) else {
        return false;
    };
    !(op[0] == 0xc0 && matches!(op[1] & 0x0f, 4 | 5))
}
