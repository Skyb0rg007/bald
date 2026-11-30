//! SPARC V9 relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
//! every type the SPARC writer does not carry out. The classification and
//! the TLS relaxations follow mold's `arch-sparc64.cc`.
//!
//! TLS relaxes in an executable: general-dynamic becomes initial-exec for a
//! thread-local the loader places and local-exec otherwise, and
//! local-dynamic becomes local-exec — in a static link `__tls_get_addr`
//! does not even exist. A kept general- or local-dynamic call names the
//! thread-local, not `__tls_get_addr`, so the scan asks for that function's
//! PLT entry itself. The writer makes the same choices from the same
//! predicates (`bald_reloc_scan::tls_form`, `gotdata_form`).

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_sparc64::{
    R_SPARC_5, R_SPARC_6, R_SPARC_7, R_SPARC_8, R_SPARC_10, R_SPARC_11, R_SPARC_13, R_SPARC_16, R_SPARC_22, R_SPARC_32,
    R_SPARC_64, R_SPARC_DISP8, R_SPARC_DISP16, R_SPARC_DISP32, R_SPARC_DISP64, R_SPARC_GOT10, R_SPARC_GOT13,
    R_SPARC_GOT22, R_SPARC_GOTDATA_HIX22, R_SPARC_GOTDATA_LOX10, R_SPARC_GOTDATA_OP, R_SPARC_GOTDATA_OP_HIX22,
    R_SPARC_GOTDATA_OP_LOX10, R_SPARC_H34, R_SPARC_H44, R_SPARC_HH22, R_SPARC_HI22, R_SPARC_HIPLT22, R_SPARC_HIX22,
    R_SPARC_HM10, R_SPARC_L44, R_SPARC_LM22, R_SPARC_LO10, R_SPARC_LOPLT10, R_SPARC_LOX10, R_SPARC_M44, R_SPARC_NONE,
    R_SPARC_OLO10, R_SPARC_PC_HH22, R_SPARC_PC_HM10, R_SPARC_PC_LM22, R_SPARC_PC10, R_SPARC_PC22, R_SPARC_PCPLT10,
    R_SPARC_PCPLT22, R_SPARC_PCPLT32, R_SPARC_PLT32, R_SPARC_PLT64, R_SPARC_REGISTER, R_SPARC_SIZE32, R_SPARC_SIZE64,
    R_SPARC_TLS_DTPOFF32, R_SPARC_TLS_DTPOFF64, R_SPARC_TLS_GD_ADD, R_SPARC_TLS_GD_CALL, R_SPARC_TLS_GD_HI22,
    R_SPARC_TLS_GD_LO10, R_SPARC_TLS_IE_ADD, R_SPARC_TLS_IE_HI22, R_SPARC_TLS_IE_LD, R_SPARC_TLS_IE_LDX,
    R_SPARC_TLS_IE_LO10, R_SPARC_TLS_LDM_ADD, R_SPARC_TLS_LDM_CALL, R_SPARC_TLS_LDM_HI22, R_SPARC_TLS_LDM_LO10,
    R_SPARC_TLS_LDO_ADD, R_SPARC_TLS_LDO_HIX22, R_SPARC_TLS_LDO_LOX10, R_SPARC_TLS_LE_HIX22, R_SPARC_TLS_LE_LOX10,
    R_SPARC_UA16, R_SPARC_UA32, R_SPARC_UA64, R_SPARC_WDISP10, R_SPARC_WDISP16, R_SPARC_WDISP19, R_SPARC_WDISP22,
    R_SPARC_WDISP30, R_SPARC_WPLT30, r_type, rtype_name,
};
use bald_got_types::GotEntry;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_INTERPOSABLE, ScanInputs, ScanResult, TlsForm, pic_error};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};

/// What an `R_SPARC_GOTDATA_OP*` load of a symbol's GOT slot becomes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GotData {
    /// The loader fills the slot: keep the load.
    Slot,
    /// An absolute value (an absolute symbol, or a weak one nothing
    /// defines): the load becomes a `mov` of the value.
    Absolute,
    /// An address fixed relative to the GOT: the load becomes an `add` to
    /// the GOT pointer.
    GotRelative,
}

/// The form a GOT load takes where the value is in reach. mold relaxes
/// every load it can.
#[inline]
pub fn gotdata_form(interposable: bool, absolute: bool) -> GotData {
    if interposable {
        GotData::Slot
    } else if absolute {
        GotData::Absolute
    } else {
        GotData::GotRelative
    }
}

/// The object's own symbol for `__tls_get_addr`, which the assembler adds
/// beside every general- and local-dynamic call.
pub fn tls_get_addr_symbol(obj: &ObjectFile) -> Option<usize> {
    (obj.first_global..obj.symbols.len()).find(|&i| obj.sym_name(&obj.symbols[i]) == b"__tls_get_addr")
}

/// Scan one file's allocated relocations. `pie` matters only to refuse
/// absolute fields no dynamic relocation can fix up.
pub fn scan_file_sparc64(
    context: &ScanInputs<'_>,
    pie: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let mut scan = Sparc64 { pie, gnu_shared: context.common.shared && !context.common.lld, calls_tls_get_addr: false };
    scan_file(&mut scan, &context.common, file_idx, obj, placements)
}

struct Sparc64 {
    pie: bool,
    gnu_shared: bool,
    /// Whether a kept general- or local-dynamic call needs `__tls_get_addr`.
    calls_tls_get_addr: bool,
}

impl RelocScan for Sparc64 {
    /// The type without `R_SPARC_OLO10`'s second addend (`r_type`).
    type Class = u32;
    type Section<'a> = ();

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &Relocations<'_>) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify<const IFUNCS: bool>(&self, _: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        let rtype = r_type(rtype);
        Ok((!matches!(
            rtype,
            R_SPARC_NONE
                | R_SPARC_TLS_GD_LO10
                | R_SPARC_TLS_GD_ADD
                | R_SPARC_TLS_GD_CALL
                | R_SPARC_TLS_LDM_LO10
                | R_SPARC_TLS_LDM_ADD
                | R_SPARC_TLS_LDM_CALL
                | R_SPARC_TLS_LDO_LOX10
                | R_SPARC_TLS_LDO_ADD
                | R_SPARC_TLS_IE_LO10
                | R_SPARC_TLS_IE_LD
                | R_SPARC_TLS_IE_LDX
                | R_SPARC_TLS_IE_ADD
                | R_SPARC_GOTDATA_OP_LOX10
                | R_SPARC_GOTDATA_OP
                | R_SPARC_SIZE32
                | R_SPARC_SIZE64
        ))
        .then_some(rtype))
    }

    /// The pointer-sized word, aligned or not: base-relative in a PIC
    /// image, symbolic against an import or a preemptible export.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        matches!(rtype, R_SPARC_64 | R_SPARC_UA64)
            || self.gnu_shared && matches!(rtype, R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10)
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        let pic = shared || self.pie;
        match rtype {
            R_SPARC_64 | R_SPARC_UA64
                if !pic
                    && s.cx.common.no_copy_reloc
                    && !s.cx.common.lld
                    && let Some(global) = s.dso()
                    && (bald_reloc_scan::nocopy_object_word(s.cx.common, global)
                        || bald_reloc_scan::dynamic_function(s.cx.common.resolution, global)) =>
            {
                // An explicit no-copy word may stay loader-bound even for a
                // function. This preserves a protected provider's address;
                // instruction fields and IFUNC canonicalization stay unchanged.
                out.loader_word(s, global);
            }
            R_SPARC_64 | R_SPARC_UA64 => out.absolute_word_or_canonical(s),
            // Narrower absolute fields and the pieces `sethi`/`or`
            // sequences build an address from.
            R_SPARC_8 | R_SPARC_5 | R_SPARC_6 | R_SPARC_7 | R_SPARC_10 | R_SPARC_11 | R_SPARC_13 | R_SPARC_16
            | R_SPARC_22 | R_SPARC_32 | R_SPARC_UA16 | R_SPARC_UA32 | R_SPARC_REGISTER | R_SPARC_OLO10
            | R_SPARC_LO10 | R_SPARC_HI22 | R_SPARC_LOX10 | R_SPARC_HIX22 | R_SPARC_HH22 | R_SPARC_HM10
            | R_SPARC_LM22 | R_SPARC_H34 | R_SPARC_H44 | R_SPARC_M44 | R_SPARC_L44 => {
                if !pic
                    && s.cx.common.no_copy_reloc
                    && !s.cx.common.lld
                    && let Some(global) = s.dso()
                    && bald_reloc_scan::nocopy_object_word(s.cx.common, global)
                {
                    out.loader_word(s, global);
                } else if !pic {
                    out.absolute_field(s, false, rtype_name)?;
                } else if !s.cx.common.lld
                    && let Some(global) = s.interposable()
                {
                    out.loader_word(s, global);
                } else {
                    out.absolute_field(s, pic, rtype_name)?;
                }
            }
            R_SPARC_TLS_DTPOFF32 | R_SPARC_TLS_DTPOFF64 => {
                s.module_tls_offset(|| rtype_name(rtype))?;
            }
            // PC-relative. `R_SPARC_GOTDATA_HIX22`/`LOX10` are relative to
            // the GOT, which moves with the code just the same.
            R_SPARC_DISP8
            | R_SPARC_DISP16
            | R_SPARC_DISP32
            | R_SPARC_DISP64
            | R_SPARC_PC10
            | R_SPARC_PC22
            | R_SPARC_PC_LM22
            | R_SPARC_PC_HH22
            | R_SPARC_PC_HM10
            | R_SPARC_WDISP10
            | R_SPARC_WDISP16
            | R_SPARC_WDISP19
            | R_SPARC_WDISP22
            | R_SPARC_GOTDATA_HIX22
            | R_SPARC_GOTDATA_LOX10 => {
                if let Some(global) = s.pc_relative_dso(rtype_name)? {
                    if matches!(rtype, R_SPARC_WDISP10 | R_SPARC_WDISP16 | R_SPARC_WDISP19 | R_SPARC_WDISP22) {
                        out.import(global, ImportKind::Direct);
                    } else {
                        out.address_import(global);
                    }
                }
            }
            // The absolute PLT forms: nothing relocates them either.
            R_SPARC_HIPLT22 | R_SPARC_LOPLT10 | R_SPARC_PLT32 | R_SPARC_PLT64
                if pic && (s.moves() || s.interposable().is_some()) =>
            {
                return Err(pic_error(
                    rtype_name,
                    s.cx.obj,
                    s.rtype(),
                    s.si(),
                    "cannot be used in a position-independent output",
                ));
            }
            // Calls, and PLT-relative words.
            R_SPARC_WDISP30 | R_SPARC_WPLT30 | R_SPARC_PCPLT32 | R_SPARC_PCPLT22 | R_SPARC_PCPLT10
            | R_SPARC_HIPLT22 | R_SPARC_LOPLT10 | R_SPARC_PLT32 | R_SPARC_PLT64 => {
                if s.cx.common.lld {
                    s.not_absolute(rtype_name)?;
                }
                if rtype == R_SPARC_WDISP30
                    && !s.shared()
                    && let Some(global) = s.dso()
                {
                    out.address_import(global);
                } else {
                    out.call(s);
                }
            }
            // A GOT slot holding the address.
            R_SPARC_GOT10 | R_SPARC_GOT13 | R_SPARC_GOT22 => out.got_address(s),
            // A GOT load the writer turns into arithmetic unless the
            // loader fills the slot (see `gotdata_form`) or the value is
            // beyond `%hix`/`%lox`'s reach, which only the layout tells:
            // the slot is there either way, as GNU ld allocates it.
            R_SPARC_GOTDATA_OP_HIX22 => out.got_address(s),
            R_SPARC_TLS_GD_HI22 => {
                if out.general_dynamic(s) == TlsForm::GeneralDynamic {
                    self.calls_tls_get_addr = true;
                }
            }
            R_SPARC_TLS_LDM_HI22 => {
                if shared {
                    out.got.push(GotEntry::TlsLdIndex);
                    self.calls_tls_get_addr = true;
                }
            }
            // Initial-exec: the TP offset from a GOT slot the loader
            // fills for a thread-local it places.
            R_SPARC_TLS_IE_HI22 if !s.cx.common.lld && !shared && s.interposable().is_none() => {
                s.local_exec(rtype_name)?;
            }
            R_SPARC_TLS_IE_HI22 => out.tp_offset(s),
            // A local-dynamic variable's offset in its module's block (its
            // sequence's first relocation answers for the rest). A library
            // may name an import, as GNU ld lets it; an executable may not.
            R_SPARC_TLS_LDO_HIX22 if !shared => s.module_tls_offset(|| rtype_name(rtype))?,
            R_SPARC_TLS_LDO_HIX22 => {}
            R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 if self.gnu_shared => {
                s.module_tls_offset(|| rtype_name(rtype))?
            }
            R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 if shared => {
                return Err(pic_error(rtype_name, s.cx.obj, s.rtype(), s.si(), "cannot be used in a shared library"));
            }
            R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 => s.local_exec(rtype_name)?,
            _ => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not supported for sparc64",
                    s.cx.obj.name,
                    rtype_name(s.rtype())
                )));
            }
        }
        Ok(0)
    }

    /// Non-PIC code names its personality routine by absolute address,
    /// aligned or not (`R_SPARC_64`, `R_SPARC_UA64`): an imported one needs
    /// a canonical PLT entry.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match r_type(rtype) {
            R_SPARC_64 | R_SPARC_UA64 | R_SPARC_32 | R_SPARC_UA32 => EhField::Absolute,
            R_SPARC_DISP64 | R_SPARC_DISP32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }

    /// A kept general- or local-dynamic call names the thread-local, not
    /// `__tls_get_addr`, so ask for that function's PLT entry here.
    fn finish(&mut self, cx: &FileCx<'_>, out: &mut Demands) -> Result<()> {
        if self.calls_tls_get_addr {
            let Some(g) = tls_get_addr_symbol(cx.obj).and_then(|si| cx.global(si)) else {
                return Err(bald_error::unsupported(format!(
                    "{}: a general- or local-dynamic TLS call needs `__tls_get_addr`, \
                     which the object does not name",
                    cx.obj.name
                )));
            };
            if cx.common.global_flags[g.index()] & GF_INTERPOSABLE != 0 {
                out.import(g, ImportKind::PltCall);
            }
        }
        Ok(())
    }
}
