//! 32-bit ARM relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
//! every type the ARM writer does not carry out. The classification follows
//! mold's `arch-arm32.cc`.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_arm::names::rtype_name;
use bald_elf_arm::{R_ARM_ABS8, R_ARM_ABS16, R_ARM_THM_ALU_ABS_G0_NC, R_ARM_THM_ALU_ABS_G3_NC};
use bald_elf_arm::{
    R_ARM_ALU_PC_G0_NC, R_ARM_LDR_PC_G0, R_ARM_LDRS_PC_G2, R_ARM_THM_ALU_PREL_11_0, R_ARM_THM_PC8, R_ARM_THM_PC12,
};
use bald_elf_arm::{
    R_ARM_BASE_PREL, R_ARM_CALL, R_ARM_GOT_BREL, R_ARM_GOT_PREL, R_ARM_GOTOFF32, R_ARM_JUMP24, R_ARM_MOVT_ABS,
    R_ARM_MOVT_PREL, R_ARM_MOVW_ABS_NC, R_ARM_MOVW_PREL_NC, R_ARM_NONE, R_ARM_PLT32, R_ARM_PREL31, R_ARM_REL32,
    R_ARM_TARGET1, R_ARM_TARGET2, R_ARM_THM_CALL, R_ARM_THM_JUMP8, R_ARM_THM_JUMP11, R_ARM_THM_JUMP19,
    R_ARM_THM_JUMP24, R_ARM_THM_MOVT_ABS, R_ARM_THM_MOVT_PREL, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVW_PREL_NC,
    R_ARM_THM_TLS_CALL, R_ARM_TLS_CALL, R_ARM_TLS_GD32, R_ARM_TLS_GOTDESC, R_ARM_TLS_IE32, R_ARM_TLS_LDM32,
    R_ARM_TLS_LDO32, R_ARM_TLS_LE32, R_ARM_V4BX,
};
use bald_elf_types::{R_ARM_ABS32, SHF_WRITE};
use bald_got_types::GotEntry;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{NarrowField, ScanInputs, ScanResult, check_narrow_field, pic_error, readonly_word_import};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};

/// Scan one file's allocated relocations. A PIE refuses absolute MOVW/MOVT
/// forms and GNU REL32 imports, which no dynamic relocation can fix up.
pub fn scan_file_arm(
    context: &ScanInputs<'_>,
    pie: bool,
    options: bald_args_elf::ArmOptions,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    scan_file(&mut Arm { pie, options }, &context.common, file_idx, obj, placements)
}

/// Debug sections resolve to link-time values only; the writer refuses
/// anything there but the absolute and DTP-relative words, so the scan
/// leaves them alone.
struct Arm {
    pie: bool,
    options: bald_args_elf::ArmOptions,
}

impl RelocScan for Arm {
    type Class = u32;
    /// Whether the section is writable: there an ABS32 to an import stays a
    /// symbolic dynamic relocation, as in lld and GNU ld (and in any section
    /// under `-z notext`, `bald_reloc_scan::notext_words`).
    type Section<'a> = bool;

    #[inline(always)]
    fn section(&self, cx: &FileCx<'_>, shndx: usize, _: &Relocations<'_>) -> Result<bool> {
        Ok(cx.obj.sections[shndx].sh_flags & SHF_WRITE != 0 || cx.common.notext_words)
    }

    #[inline(always)]
    fn classify(&self, _: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        // TARGET1 and TARGET2 classify as the type they read as.
        let rtype = self.options.effective(rela.rtype());
        Ok((rtype != R_ARM_V4BX && (rtype != R_ARM_NONE || rela.sym() != 0)).then_some(rtype))
    }

    #[inline(always)]
    fn collect_ifunc(&self, rtype: u32) -> bool {
        rtype != R_ARM_NONE
    }

    /// A pointer-sized absolute word: base-relative in a PIC image,
    /// symbolic against an import. TARGET1 is ABS32 on Linux; it is what
    /// `.init_array` entries use.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        matches!(rtype, R_ARM_ABS32 | R_ARM_TARGET1)
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, writable: &mut bool, out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        if bald_elf_arm::static_base_relative(rtype) {
            if rtype == bald_elf_arm::R_ARM_SBREL32 && !s.cx.common.lld {
                return Err(bald_error::unsupported(format!(
                    "{}: R_ARM_SBREL32 is not supported in GNU mode",
                    s.cx.obj.name
                )));
            }
            out.pc_relative(s, rtype_name)?;
            return Ok(0);
        }
        match rtype {
            // EHABI compact entries name their personality without writing a
            // pointer. Keep the import and its as-needed DSO, without a PLT.
            R_ARM_NONE => {
                if s.cx.obj.sections[s.shndx].sh_type == bald_elf_arm::SHT_ARM_EXIDX {
                    out.import_if(s.interposable(), ImportKind::AbsRef);
                }
            }
            // Bound by the loader, as aarch64's ABS64: no copy and no
            // canonical PLT for a word it can simply fill in, unless an
            // executable's read-only data holds it.
            R_ARM_ABS32 | R_ARM_TARGET1 => {
                out.absolute_word(s);
                if !shared && !*writable {
                    out.import_if(s.dso(), readonly_word_import(s.cx.common));
                }
            }
            // A symbol's address built in registers: no dynamic relocation
            // can patch a MOVW/MOVT pair.
            // ... or a byte at a time (Thumb-1 execute-only code), or a
            // narrow data field.
            R_ARM_MOVW_ABS_NC
            | R_ARM_MOVT_ABS
            | R_ARM_THM_MOVW_ABS_NC
            | R_ARM_THM_MOVT_ABS
            | R_ARM_THM_ALU_ABS_G0_NC..=R_ARM_THM_ALU_ABS_G3_NC
            | R_ARM_ABS16
            | R_ARM_ABS8 => {
                let pic = shared || self.pie;
                // A MOVW/MOVT pair against a global the loader may bind:
                // refused by GNU ld against any global, by lld against one
                // the loader may bind elsewhere.
                if pic
                    && matches!(
                        rtype,
                        R_ARM_MOVW_ABS_NC
                            | R_ARM_MOVT_ABS
                            | R_ARM_THM_MOVW_ABS_NC
                            | R_ARM_THM_MOVT_ABS
                    )
                    && s.gidx().is_some()
                    && !s.moves()
                {
                    let site = (s.cx.obj, rtype, s.si());
                    check_narrow_field(rtype_name, site, s.flags(), s.cx.common.lld, NarrowField::RefuseAll)?;
                }
                out.absolute_field(s, pic, rtype_name)?;
            }
            // `.ARM.extab`'s pointer to the personality routine: code,
            // reached through a PLT entry wherever the loader binds it.
            // Nothing PC-relative reaches an absolute symbol in a PIC
            // image (lld refuses these; GNU ld writes the load address
            // plus the value).
            R_ARM_PREL31 => {
                s.not_absolute(rtype_name)?;
                out.call(s);
            }
            // PC-relative references, and offsets from the GOT, which moves
            // with the image too: an import reached this way from an
            // executable needs a canonical PLT or a copy, and a shared
            // library cannot reach a preemptible symbol this way at all.
            R_ARM_REL32 if !s.cx.common.lld => {
                let imported = s.pc_relative_dso(rtype_name)?;
                if self.pie && imported.is_some() {
                    return Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), "cannot be used in a position-independent output"));
                }
                if let Some(global) = imported {
                    out.import(global, ImportKind::Direct);
                }
            }
            R_ARM_REL32
            | R_ARM_MOVW_PREL_NC
            | R_ARM_MOVT_PREL
            | R_ARM_THM_MOVW_PREL_NC
            | R_ARM_THM_MOVT_PREL
            | R_ARM_GOTOFF32
            // ADR and literal loads (`adr r0, sym`, `ldr r1, sym`).
            | R_ARM_LDR_PC_G0
            | R_ARM_ALU_PC_G0_NC..=R_ARM_LDRS_PC_G2
            | R_ARM_THM_PC8
            | R_ARM_THM_ALU_PREL_11_0
            | R_ARM_THM_PC12 => out.pc_relative(s, rtype_name)?,
            // Calls and tail calls: through the PLT to an import or to an
            // export of this library the loader may interpose.
            R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PLT32 | R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {
                s.not_absolute(rtype_name)?;
                out.call(s);
            }
            // Short Thumb branches. A conditional B.W goes through a PLT
            // entry (its Thumb stub) to an import or a preemptible export,
            // as in GNU ld and lld; the 16-bit forms are too short to reach
            // one, so a shared library cannot point them at a preemptible
            // symbol.
            R_ARM_THM_JUMP19 => {
                s.not_absolute(rtype_name)?;
                out.call(s);
            }
            R_ARM_THM_JUMP11 | R_ARM_THM_JUMP8 => s.not_preemptible(rtype_name)?,
            // GOT-relative loads of an address. TARGET2 is GOT_PREL on
            // Linux: the typeinfo pointers of `.ARM.extab`.
            R_ARM_GOT_PREL | R_ARM_GOT_BREL | R_ARM_TARGET2 => out.got_address(s),
            R_ARM_TLS_GD32 => out.tls_index(s),
            R_ARM_TLS_LDM32 => out.got.push(GotEntry::TlsLdIndex),
            R_ARM_TLS_IE32 => out.tp_offset(s),
            // TLS descriptors. The literal word (GOTDESC) anchors the slot;
            // the call names the same one.
            R_ARM_TLS_GOTDESC => {
                // GNU's undefweak resolver yields a null address. A TP-offset
                // slot instead yields TP, so this descriptor cannot relax.
                if !s.cx.common.lld
                    && s.interposable().is_some()
                    && s.dso().is_none()
                    && s.gidx().is_some_and(|id| s.cx.common.resolution.globals[id.index()].is_undefined_weak())
                {
                    out.slot(GotEntry::TlsDesc(s.got_target()), s.interposable(), ImportKind::Tls);
                } else {
                    out.tls_descriptor(s);
                }
            }
            R_ARM_TLS_LE32 if shared => {
                return Err(bald_error::unsupported(format!(
                    "{}: R_ARM_TLS_LE32 against `{}` cannot be used in a shared \
                     library; recompile with -fPIC",
                    s.cx.obj.name,
                    s.symbol_name(),
                )));
            }
            R_ARM_TLS_LE32 => s.local_exec(rtype_name)?,
            // An offset in this module's TLS block: none for another
            // module's thread-local (GNU ld: "unresolvable", lld refuses).
            // lld refuses a shared library's preemptible one too, which
            // GNU ld binds to the library's own block.
            R_ARM_TLS_LDO32 => {
                s.module_tls_offset(|| rtype_name(rtype))?;
                if shared && s.cx.common.lld && s.interposable().is_some() {
                    let what = "cannot be used against a preemptible symbol";
                    return Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), what));
                }
            }
            R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL if s.cx.common.lld => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not supported by the LLD personality", s.cx.obj.name, rtype_name(rtype)
                )));
            }
            R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL | R_ARM_BASE_PREL => {}
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not supported for 32-bit ARM",
                    s.cx.obj.name,
                    rtype_name(other)
                )));
            }
        }
        Ok(0)
    }

    /// An absolute personality pointer, from non-PIC code, to an import
    /// needs a canonical PLT entry.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match rtype {
            R_ARM_ABS32 => EhField::Absolute,
            R_ARM_REL32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}
