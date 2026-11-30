//! ppc64 (ELFv2) relocation scan: which GOT slots, PLT entries and dynamic
//! symbols each relocation needs, and the TLS relaxation decisions the apply
//! pass must repeat exactly.
//!
//! PowerPC position-independent code reaches everything through r2, the TOC
//! pointer: `.toc` entries (plain data with `R_PPC64_ADDR64`) hold addresses,
//! GOT-relative forms name `.got` slots, and calls into another module go
//! through a PLT stub that loads the target from `.plt` and saves r2. A
//! general- or local-dynamic TLS sequence carries marker relocations
//! (`R_PPC64_TLSGD`/`R_PPC64_TLSLD` on its `bl __tls_get_addr`, and
//! `R_PPC64_TLS` on the access that uses an initial-exec offset), and those
//! markers are what make it safe to rewrite the sequence in an executable.

use bald_got_types::GotEntry;
pub mod calls;

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_ppc64::{
    Abi, R_PPC64_ADDR14, R_PPC64_ADDR14_BRNTAKEN, R_PPC64_ADDR14_BRTAKEN, R_PPC64_ADDR16, R_PPC64_ADDR16_DS,
    R_PPC64_ADDR16_HA, R_PPC64_ADDR16_HI, R_PPC64_ADDR16_HIGH, R_PPC64_ADDR16_HIGHA, R_PPC64_ADDR16_HIGHER,
    R_PPC64_ADDR16_HIGHERA, R_PPC64_ADDR16_HIGHEST, R_PPC64_ADDR16_HIGHESTA, R_PPC64_ADDR16_LO, R_PPC64_ADDR16_LO_DS,
    R_PPC64_ADDR24, R_PPC64_ADDR32, R_PPC64_DTPMOD64, R_PPC64_DTPREL16, R_PPC64_DTPREL16_DS, R_PPC64_DTPREL16_HA,
    R_PPC64_DTPREL16_HI, R_PPC64_DTPREL16_HIGH, R_PPC64_DTPREL16_HIGHA, R_PPC64_DTPREL16_HIGHER,
    R_PPC64_DTPREL16_HIGHERA, R_PPC64_DTPREL16_HIGHEST, R_PPC64_DTPREL16_HIGHESTA, R_PPC64_DTPREL16_LO,
    R_PPC64_DTPREL16_LO_DS, R_PPC64_DTPREL34, R_PPC64_DTPREL64, R_PPC64_ENTRY, R_PPC64_GOT_DTPREL16_DS,
    R_PPC64_GOT_DTPREL16_HA, R_PPC64_GOT_DTPREL16_HI, R_PPC64_GOT_DTPREL16_LO_DS, R_PPC64_GOT_PCREL34,
    R_PPC64_GOT_TLSGD_PCREL34, R_PPC64_GOT_TLSGD16, R_PPC64_GOT_TLSGD16_HA, R_PPC64_GOT_TLSGD16_HI,
    R_PPC64_GOT_TLSGD16_LO, R_PPC64_GOT_TLSLD_PCREL34, R_PPC64_GOT_TLSLD16, R_PPC64_GOT_TLSLD16_HA,
    R_PPC64_GOT_TLSLD16_HI, R_PPC64_GOT_TLSLD16_LO, R_PPC64_GOT_TPREL_PCREL34, R_PPC64_GOT_TPREL16_DS,
    R_PPC64_GOT_TPREL16_HA, R_PPC64_GOT_TPREL16_HI, R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_GOT16, R_PPC64_GOT16_DS,
    R_PPC64_GOT16_HA, R_PPC64_GOT16_HI, R_PPC64_GOT16_LO, R_PPC64_GOT16_LO_DS, R_PPC64_NONE, R_PPC64_PCREL_OPT,
    R_PPC64_PCREL34, R_PPC64_PLT_PCREL34, R_PPC64_PLT_PCREL34_NOTOC, R_PPC64_PLT16_HA, R_PPC64_PLT16_HI,
    R_PPC64_PLT16_LO, R_PPC64_PLT16_LO_DS, R_PPC64_PLTCALL, R_PPC64_PLTCALL_NOTOC, R_PPC64_PLTSEQ,
    R_PPC64_PLTSEQ_NOTOC, R_PPC64_REL14, R_PPC64_REL14_BRNTAKEN, R_PPC64_REL14_BRTAKEN, R_PPC64_REL16,
    R_PPC64_REL16_HA, R_PPC64_REL16_HI, R_PPC64_REL16_LO, R_PPC64_REL24, R_PPC64_REL24_NOTOC, R_PPC64_REL24_P9NOTOC,
    R_PPC64_REL32, R_PPC64_REL64, R_PPC64_TLS, R_PPC64_TLSGD, R_PPC64_TLSLD, R_PPC64_TOC16, R_PPC64_TOC16_DS,
    R_PPC64_TOC16_HA, R_PPC64_TOC16_HI, R_PPC64_TOC16_LO, R_PPC64_TOC16_LO_DS, R_PPC64_TPREL16, R_PPC64_TPREL16_DS,
    R_PPC64_TPREL16_HA, R_PPC64_TPREL16_HI, R_PPC64_TPREL16_HIGH, R_PPC64_TPREL16_HIGHA, R_PPC64_TPREL16_HIGHER,
    R_PPC64_TPREL16_HIGHERA, R_PPC64_TPREL16_HIGHEST, R_PPC64_TPREL16_HIGHESTA, R_PPC64_TPREL16_LO,
    R_PPC64_TPREL16_LO_DS, R_PPC64_TPREL34, R_PPC64_TPREL64, STO_PPC64_LOCAL_MASK, rtype_name,
};
use bald_elf_ppc64::{R_PPC64_REL16DX_HA, absolute34};
use bald_elf_ppc64_abi::{R_PPC64_ADDR64, R_PPC64_TOC};
use bald_elf_types::{SHF_WRITE, STT_FUNC, STT_GNU_IFUNC};
use bald_input_types::{FileId, FileRef, ObjectFile, SectionRelocationId};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{
    GF_DYNAMIC, GF_RELAXABLE, GF_UNDEFINED_WEAK, NarrowField, ScanInputs, ScanResult, check_narrow_field, pic_error,
};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, note_consumed, scan_eh_frame, scan_file};
use bald_resolve_types::{Definition, Resolution};
use std::marker::PhantomData;

/// What a TLS access sequence becomes. The scan allocates for the form and
/// the apply pass rewrites to it, so both call the same functions below.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsForm {
    /// Kept as compiled.
    Keep,
    /// Rewritten to load the TP offset from a GOT slot.
    InitialExec,
    /// Rewritten to add a link-time TP offset to r13.
    LocalExec,
}

/// General-dynamic: an executable knows the module, so the call goes away —
/// to initial-exec when another module may supply the variable, to
/// local-exec when this one does. Without markers the calls cannot be found.
#[inline]
pub fn gd_form(shared: bool, interposable: bool, markers: bool) -> TlsForm {
    match (shared || !markers, interposable) {
        (true, _) => TlsForm::Keep,
        (false, true) => TlsForm::InitialExec,
        (false, false) => TlsForm::LocalExec,
    }
}

/// Local-dynamic: an executable's own block is the one at r13.
#[inline]
pub fn ld_form(shared: bool, markers: bool) -> TlsForm {
    if shared || !markers { TlsForm::Keep } else { TlsForm::LocalExec }
}

/// Initial-exec: the offset is a link-time constant for an executable's own
/// variable. The access instruction always carries its `R_PPC64_TLS` marker.
#[inline]
pub fn ie_form(shared: bool, interposable: bool, markers: bool) -> TlsForm {
    if shared || interposable || !markers { TlsForm::Keep } else { TlsForm::LocalExec }
}

/// Can this section's general- and local-dynamic sequences be rewritten?
/// Only when every call carries its marker (GCC and binutils have emitted
/// them since 2009) and no sequence uses the `_HI` forms, which have no
/// rewrite. Both passes ask this of the same relocations.
pub fn section_has_tls_markers(obj: &ObjectFile, relas: &Relocations<'_>) -> bool {
    let mut markers = false;
    for (index, rela) in relas.iter().enumerate() {
        match rela.rtype() {
            R_PPC64_TLSGD | R_PPC64_TLSLD => markers = true,
            R_PPC64_GOT_TLSGD16_HI | R_PPC64_GOT_TLSLD16_HI => return false,
            R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC | R_PPC64_PLTCALL | R_PPC64_PLTCALL_NOTOC
                if !index.checked_sub(1).and_then(|i| relas.get(i)).is_some_and(|marker| {
                    matches!(marker.rtype(), R_PPC64_TLSGD | R_PPC64_TLSLD)
                        && marker_insn(marker.r_offset) == marker_insn(rela.r_offset)
                }) && obj.symbols.get(rela.sym() as usize).is_some_and(|symbol| {
                    let name = obj.sym_name_tail(symbol);
                    name.starts_with(b"__tls_get_addr\0") || name.starts_with(b"__tls_get_addr@")
                }) =>
            {
                return false;
            }
            _ => {}
        }
    }
    markers
}

/// IE-to-LE changes both the GOT load and its marked use of r13. Keep
/// irregular or legacy sequences intact unless every load/use pair is
/// explicit. This one section walk is lazy and allocates nothing.
pub fn section_has_ie_markers(relas: &Relocations<'_>) -> bool {
    let mut found = false;
    let mut remaining = relas.iter();
    while let Some(rela) = remaining.next() {
        match rela.rtype() {
            R_PPC64_GOT_TPREL16_LO_DS | R_PPC64_GOT_TPREL16_DS | R_PPC64_GOT_TPREL_PCREL34 => {
                if !remaining.next().is_some_and(|marker| marker.rtype() == R_PPC64_TLS && marker.sym() == rela.sym()) {
                    return false;
                }
                found = true;
            }
            R_PPC64_TLS => return false,
            _ => {}
        }
    }
    found
}

/// Where a marker's call instruction is: the marker itself for the TOC form,
/// one byte before it for the Power10 PC-relative form (whose markers sit at
/// an odd offset precisely so the two can be told apart).
#[inline]
pub fn marker_insn(r_offset: u64) -> u64 {
    r_offset & !3
}

/// The `bl __tls_get_addr` of a general- or local-dynamic sequence being
/// rewritten, between its marker and the call relocation that follows the
/// marker at the same instruction. Shared by the scan and the call planner
/// (`bald_ppc64_calls`) so both drop the same calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelaxedCall(Option<u64>);

impl RelaxedCall {
    /// A `R_PPC64_TLSGD` or `R_PPC64_TLSLD` marker at `r_offset`: its call
    /// is dropped unless the sequence is kept as compiled.
    #[inline]
    pub fn marker(
        &mut self,
        rtype: u32,
        r_offset: u64,
        shared: bool,
        interposable: bool,
        markers: impl FnOnce() -> bool,
    ) {
        let form =
            if rtype == R_PPC64_TLSLD { ld_form(shared, markers()) } else { gd_form(shared, interposable, markers()) };
        if form != TlsForm::Keep {
            self.0 = Some(marker_insn(r_offset));
        }
    }

    /// Whether the call at `r_offset` is the one the last rewritten marker
    /// named, which the rewrite drops. Taking it clears the mark.
    #[inline]
    pub fn take(&mut self, r_offset: u64) -> bool {
        let dropped = self.0 == Some(r_offset);
        if dropped {
            self.0 = None;
        }
        dropped
    }
}

/// What a general- or local-dynamic marker at `relas[at]` sits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerSite {
    /// The call: a `bl` (`R_PPC64_REL24*`) or an inline PLT call's `bctrl`
    /// (`R_PPC64_PLTCALL*`). A Power10 one is rewritten as a single
    /// instruction, since no TOC-restoring instruction follows it.
    Call { pcrel: bool },
    /// An instruction of an inline PLT sequence (`-fno-plt`, `-mlongcall`)
    /// before its `bctrl`: the `addis`/`ld` or `pld` of the PLT slot, or the
    /// `mtctr`. A rewritten sequence makes it a `nop` (two for a prefixed
    /// `pld`), as GNU ld does.
    InlinePlt { prefixed: bool },
}

/// Classify the instruction `relas[at]`, a TLS marker, names by the other
/// relocations at the same instruction. GNU as puts a Power10 marker on the
/// `bl` and pairs it with `R_PPC64_REL24_NOTOC`; lld's convention is a
/// marker one byte further on.
pub fn marker_site(relas: &Relocations<'_>, at: usize) -> MarkerSite {
    let insn = marker_insn(relas.at(at).r_offset);
    let same = |rela: &Rela| marker_insn(rela.r_offset) == insn;
    let before = relas.slice(..at).iter().rev().take_while(same);
    let mut pcrel = relas.at(at).r_offset & 3 == 1;
    for rela in relas.slice(at + 1..).iter().take_while(same).chain(before) {
        match rela.rtype() {
            R_PPC64_PLT16_HA | R_PPC64_PLT16_HI | R_PPC64_PLT16_LO | R_PPC64_PLT16_LO_DS | R_PPC64_PLTSEQ
            | R_PPC64_PLTSEQ_NOTOC => {
                return MarkerSite::InlinePlt { prefixed: false };
            }
            R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC => {
                return MarkerSite::InlinePlt { prefixed: true };
            }
            R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC | R_PPC64_PLTCALL_NOTOC => pcrel = true,
            _ => {}
        }
    }
    MarkerSite::Call { pcrel }
}

/// Absolute or PC-relative forms that materialize a symbol's address in the
/// instruction stream or in data narrower than a pointer. Against a symbol
/// in a shared library, an executable needs a copy of the data in its own
/// image. REL32/REL64 can also reach an ELFv2 canonical function entry;
/// other narrow forms cannot assume a library's function address fits.
fn address_form(rtype: u32) -> bool {
    absolute34(rtype)
        || matches!(
            rtype,
            R_PPC64_ADDR32
                | R_PPC64_ADDR16
                | R_PPC64_ADDR16_LO
                | R_PPC64_ADDR16_HI
                | R_PPC64_ADDR16_HA
                | R_PPC64_ADDR16_HIGH
                | R_PPC64_ADDR16_HIGHA
                | R_PPC64_ADDR16_HIGHER
                | R_PPC64_ADDR16_HIGHERA
                | R_PPC64_ADDR16_HIGHEST
                | R_PPC64_ADDR16_HIGHESTA
                | R_PPC64_ADDR16_DS
                | R_PPC64_ADDR16_LO_DS
                | R_PPC64_TOC16
                | R_PPC64_TOC16_LO
                | R_PPC64_TOC16_HI
                | R_PPC64_TOC16_HA
                | R_PPC64_TOC16_DS
                | R_PPC64_TOC16_LO_DS
                | R_PPC64_REL32
                | R_PPC64_REL64
                | R_PPC64_REL16
                | R_PPC64_REL16_LO
                | R_PPC64_REL16_HI
                | R_PPC64_REL16_HA
                | R_PPC64_REL16DX_HA
                | R_PPC64_PCREL34
        )
}

/// The `address_form` relocations relative to the PC or to the TOC, both of
/// which move with a PIC image: an absolute symbol is out of their reach
/// there, and a preemptible one out of a shared library's (lld refuses
/// them; GNU ld writes the load address plus the value, or a text
/// relocation).
fn image_relative(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_TOC16
            | R_PPC64_TOC16_LO
            | R_PPC64_TOC16_HI
            | R_PPC64_TOC16_HA
            | R_PPC64_TOC16_DS
            | R_PPC64_TOC16_LO_DS
            | R_PPC64_REL32
            | R_PPC64_REL64
            | R_PPC64_REL16
            | R_PPC64_REL16_LO
            | R_PPC64_REL16_HI
            | R_PPC64_REL16_HA
            | R_PPC64_REL16DX_HA
            | R_PPC64_PCREL34
    )
}

/// The `image_relative` forms measured from the TOC base.
fn toc_relative(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_TOC16 | R_PPC64_TOC16_LO | R_PPC64_TOC16_HI | R_PPC64_TOC16_HA | R_PPC64_TOC16_DS | R_PPC64_TOC16_LO_DS
    )
}

/// Relocations that need nothing from the link beyond their symbol's value.
fn inert(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_NONE
            | R_PPC64_ADDR14
            | R_PPC64_ADDR14_BRTAKEN
            | R_PPC64_ADDR14_BRNTAKEN
            | R_PPC64_ADDR24
            | R_PPC64_ENTRY
            | R_PPC64_PLTSEQ
            | R_PPC64_PLTSEQ_NOTOC
            | R_PPC64_PLTCALL
            | R_PPC64_PLTCALL_NOTOC
            | R_PPC64_PCREL_OPT
    )
}

/// Offsets from the start of this module's TLS block, which a variable in
/// another module is not in.
fn dtp_relative(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_DTPREL16
            | R_PPC64_DTPREL16_LO
            | R_PPC64_DTPREL16_HI
            | R_PPC64_DTPREL16_HA
            | R_PPC64_DTPREL16_DS
            | R_PPC64_DTPREL16_LO_DS
            | R_PPC64_DTPREL16_HIGH
            | R_PPC64_DTPREL16_HIGHA
            | R_PPC64_DTPREL16_HIGHER
            | R_PPC64_DTPREL16_HIGHERA
            | R_PPC64_DTPREL16_HIGHEST
            | R_PPC64_DTPREL16_HIGHESTA
            | R_PPC64_DTPREL34
    )
}

/// Local-exec forms: only an executable's thread pointer offsets are known.
fn local_exec(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_TPREL16
            | R_PPC64_TPREL16_LO
            | R_PPC64_TPREL16_HI
            | R_PPC64_TPREL16_HA
            | R_PPC64_TPREL16_DS
            | R_PPC64_TPREL16_LO_DS
            | R_PPC64_TPREL16_HIGH
            | R_PPC64_TPREL16_HIGHA
            | R_PPC64_TPREL16_HIGHER
            | R_PPC64_TPREL16_HIGHERA
            | R_PPC64_TPREL16_HIGHEST
            | R_PPC64_TPREL16_HIGHESTA
            | R_PPC64_TPREL34
    )
}

fn name(rtype: u32) -> String {
    rtype_name(rtype).map_or_else(|| format!("ppc64 relocation type {rtype}"), str::to_owned)
}

/// Bits 5-7 of a ppc64 link's per-global flag byte: the defining symbol's
/// `STO_PPC64_LOCAL` field, exactly where st_other keeps it, so
/// `flags & STO_PPC64_LOCAL_MASK` reads back as an st_other. The other
/// targets leave these bits clear. In GNU executables, also mark imported
/// protected objects so the scan can retain text relocations without a DSO
/// lookup at each address-forming instruction.
pub fn record_attributes(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject<'_>],
    resolution: &Resolution,
    flags: &mut [u8],
    gnu_nopie: bool,
    gnu_aliases: bool,
) {
    use rayon::prelude::*;
    let aliases = bald_dso_aliases::StrongAliases::default();
    flags.par_iter_mut().zip(&resolution.globals).for_each(|(flag, global)| {
        if let Definition::Section(r) = global.def {
            *flag |= files[r.file.index()].symbols[r.sym.index()].st_other & STO_PPC64_LOCAL_MASK;
        } else if gnu_nopie
            && let Definition::Dynamic { source, sym_type: bald_elf_types::STT_OBJECT, .. } = global.def
            && source.dso().is_some_and(|provider| {
                dsos.get(provider.index()).and_then(|dso| dso.definition(global.name())).is_some_and(|symbol| {
                    symbol.protected
                        || symbol.weak
                            && aliases.find(dsos, provider.index(), symbol).is_some_and(|(_, strong)| strong.protected)
                })
            })
        {
            // DYNAMIC+RELAXABLE marks an imported object that cannot be copied.
            *flag |= GF_RELAXABLE;
        }
    });
    // A GNU script's `alias = f;` enters `f` where `f` is entered.
    for symbol in &resolution.script_symbols {
        if gnu_aliases
            && let Some(target) = symbol.alias
            && let Definition::Section(r) = resolution.globals[target.index()].def
        {
            flags[symbol.global.index()] |=
                files[r.file.index()].symbols[r.sym.index()].st_other & STO_PPC64_LOCAL_MASK;
        }
    }
}

/// GNU ld 2.44's position-dependent executable: a writable narrow or
/// PC-relative field naming a weak reference the loader may bind takes a
/// record of its own type, as a pointer does (`nopie_weak_words`), so a
/// definition the loader finds is seen; lld writes the link-time zero.
#[cold]
#[inline(never)]
fn loader_weak_field(s: &Site<'_>, rtype: u32) -> bool {
    !s.cx.common.pic
        && !s.cx.common.lld
        && s.flags() & GF_UNDEFINED_WEAK != 0
        && matches!(rtype, R_PPC64_ADDR32 | R_PPC64_ADDR16 | R_PPC64_REL32 | R_PPC64_REL64)
        && s.cx.obj.sections[s.shndx].sh_flags & SHF_WRITE != 0
}

/// A TP- or DTP-relative offset is a link-time constant only for a variable
/// in this module's own TLS block: like GNU ld and lld, refuse one against a
/// shared library's.
fn tls_not_in_dso(s: &Site<'_>, rtype: u32) -> Result<()> {
    if s.dso().is_some() {
        return Err(bald_error::unsupported(format!(
            "{}: {} against `{}`, which a shared library defines, cannot be resolved \
             at link time; recompile with -fPIC",
            s.cx.obj.name,
            name(rtype),
            s.symbol_name()
        )));
    }
    Ok(())
}

/// The Power10 forms: PC-relative, TOC-less code that only ELFv2 defines.
fn power10(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_REL24_NOTOC
            | R_PPC64_REL24_P9NOTOC
            | R_PPC64_PLTSEQ_NOTOC
            | R_PPC64_PLTCALL_NOTOC
            | R_PPC64_PCREL_OPT
            | R_PPC64_PCREL34
            | R_PPC64_GOT_PCREL34
            | R_PPC64_PLT_PCREL34
            | R_PPC64_PLT_PCREL34_NOTOC
            | R_PPC64_TPREL34
            | R_PPC64_DTPREL34
            | R_PPC64_GOT_TLSGD_PCREL34
            | R_PPC64_GOT_TLSLD_PCREL34
            | R_PPC64_GOT_TPREL_PCREL34
    )
}

#[doc(hidden)]
pub fn scan_file_ppc64<A: Abi>(
    context: &ScanInputs<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    scan_file(&mut Ppc64::<A>(PhantomData), &context.common, file_idx, obj, placements)
}

/// Debug sections resolve to link-time values and create no demand.
struct Ppc64<A>(PhantomData<A>);

/// What a section's TLS sequences allow, asked once.
struct Markers<'a> {
    relas: &'a Relocations<'a>,
    has_markers: Option<bool>,
    has_ie_markers: Option<bool>,
    relaxed_call: RelaxedCall,
}

impl Markers<'_> {
    #[inline]
    fn markers(&mut self, obj: &ObjectFile) -> bool {
        let relas = self.relas;
        *self.has_markers.get_or_insert_with(|| section_has_tls_markers(obj, relas))
    }

    fn ie_markers(&mut self) -> bool {
        *self.has_ie_markers.get_or_insert_with(|| section_has_ie_markers(self.relas))
    }
}

/// Inline PLT operands name a call slot, not a general function-address slot.
#[inline]
fn inline_plt(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_PLT16_LO
            | R_PPC64_PLT16_HI
            | R_PPC64_PLT16_HA
            | R_PPC64_PLT16_LO_DS
            | R_PPC64_PLT_PCREL34
            | R_PPC64_PLT_PCREL34_NOTOC
    )
}

impl<A: Abi> RelocScan for Ppc64<A> {
    type Class = u32;
    type Section<'a> = Markers<'a>;

    fn collect_ifunc(&self, rtype: u32) -> bool {
        !inline_plt(rtype)
    }

    #[inline(always)]
    fn section<'a>(&self, _: &FileCx<'a>, _: usize, relas: &'a Relocations<'a>) -> Result<Markers<'a>> {
        Ok(Markers { relas, has_markers: None, has_ie_markers: None, relaxed_call: RelaxedCall::default() })
    }

    #[inline(always)]
    fn classify<const IFUNCS: bool>(&self, cx: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        // Classic relative branches are valid in both ABIs and personalities;
        // they need none of the extended instruction-family validation below.
        if matches!(rtype, R_PPC64_REL24 | R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN) {
            return Ok(Some(rtype));
        }
        if cx.common.lld && (matches!(rtype, R_PPC64_REL24_P9NOTOC | R_PPC64_REL16DX_HA) || absolute34(rtype)) {
            return Err(bald_error::unsupported(format!(
                "{}: {} is not supported by ld.lld",
                cx.obj.name,
                name(rtype)
            )));
        }
        if A::V1 && power10(rtype) {
            return Err(bald_error::unsupported(format!(
                "{}: {} is Power10 code, which the big-endian ELFv1 ABI does not have",
                cx.obj.name,
                name(rtype)
            )));
        }
        if A::V1 && matches!(rtype, R_PPC64_PLT16_HA | R_PPC64_PLT16_HI | R_PPC64_PLT16_LO | R_PPC64_PLT16_LO_DS) {
            return Err(bald_error::unsupported(format!(
                "{}: ELFv1 inline PLT descriptor relocations are not supported: {}",
                cx.obj.name,
                name(rtype)
            )));
        }
        // Only GNU links bind an allocated DTPREL64 word dynamically: a
        // shared library's, or an executable's naming a library's variable.
        // ld.lld checks one naming a global.
        if rtype == R_PPC64_DTPREL64 && (rela.sym() as usize) < cx.obj.first_global && (cx.common.lld || !cx.shared) {
            return Ok(None);
        }
        // A DTP-relative offset to a local is this module's: nothing to ask.
        if dtp_relative(rtype) && (rela.sym() as usize) < cx.obj.first_global {
            return Ok(None);
        }
        Ok((!inert(rtype)).then_some(rtype))
    }

    /// ELFv1's descriptors hold the TOC pointer as an absolute word,
    /// pointed at `.TOC.` when the object was read.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        matches!(rtype, R_PPC64_ADDR64 | R_PPC64_TOC)
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, section: &mut Markers<'_>, out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        let interposable = s.interposable().is_some();
        match rtype {
            R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC => {
                out.local_call(s);
                if section.relaxed_call.take(s.rela.r_offset) {
                    // Dropped, but still the live section's reference: an
                    // import it names stays in `.dynsym`, as on x86.
                    note_consumed(s.cx, &s.relas.slice(s.index..s.index + 1), out);
                    return Ok(0);
                }
                s.not_absolute(name)?;
                if let Some(g) = s.interposable() {
                    out.import(g, ImportKind::PltCall);
                    out.notoc_plt |= matches!(rtype, R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC);
                }
            }
            // A conditional branch to a function the loader binds goes
            // through its PLT stub (`bald_ppc64_calls::Calls::local_branch`).
            R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => {
                out.local_call(s);
                s.not_absolute(name)?;
                out.import_if(s.interposable(), ImportKind::PltCall);
            }
            // GNU ld leaves writable PC-relative words (and read-only words
            // under -z notext) to the loader in PIC output, including functions and undefined weak symbols.
            // Protected definitions bind relative fields locally.
            R_PPC64_REL32
                if !s.cx.common.lld
                    && s.cx.common.pic
                    && !shared
                    && s.cx.common.notext_words
                    && !s.cx.common.no_copy_reloc
                    && s.flags() & GF_RELAXABLE == 0
                    && s.cx.obj.sections[s.shndx].sh_flags & SHF_WRITE == 0
                    && let Some(global) = s.dso()
                    && !bald_reloc_scan::dynamic_pc32(s.cx.common.resolution, global) =>
            {
                // A shared object's address can be more than 2 GiB
                // from the PIE even when text relocations are allowed.
                out.import(global, ImportKind::AbsRef);
                out.import(global, ImportKind::Direct);
            }
            R_PPC64_REL32 | R_PPC64_REL64
                if !s.cx.common.lld
                    && (s.cx.obj.sections[s.shndx].sh_flags & SHF_WRITE != 0 || s.cx.common.notext_words)
                    && s.flags() & bald_reloc_scan::GF_RELAXABLE == 0
                    && let Some(global) = s.interposable()
                    && (s.cx.common.pic
                        || s.dso().is_some() && !bald_reloc_scan::dynamic_pc32(s.cx.common.resolution, global)) =>
            {
                out.loader_word(s, global);
            }
            // A word the loader may bind: an import, a preemptible export,
            // or a weak reference left to it (crtstuff's `_ITM_*` hooks),
            // as on every other target.
            R_PPC64_ADDR64 => out.absolute_word_or_canonical(s),
            R_PPC64_TOC => out.absolute_word(s),
            // ld.lld refuses one naming another module's thread-local,
            // which GNU ld leaves to a record (LLD 23 writes a stand-in).
            R_PPC64_DTPREL64 if s.cx.common.lld => tls_not_in_dso(s, rtype)?,
            R_PPC64_DTPREL64 => {
                if let Some(global) = s.interposable() {
                    out.loader_word(s, global);
                }
            }
            _ if address_form(rtype) => {
                if absolute34(rtype) {
                    out.absolute_field(s, s.cx.common.pic, name)?;
                    return Ok(0);
                }
                out.toc_base |= toc_relative(rtype);
                if !s.cx.common.lld
                    && s.cx.common.pic
                    && !image_relative(rtype)
                    && s.alloc
                    && (s.moves() || interposable)
                    && !(s.cx.common.has_ifuncs
                        && (s.flags() & bald_reloc_scan::GF_IFUNC != 0
                            || s.cx.obj.symbols[s.si()].sym_type() == STT_GNU_IFUNC))
                {
                    out.absolute.push(SectionRelocationId::from_usize_unchecked(s.shndx, s.index));
                    out.import_if(s.interposable(), ImportKind::AbsRef);
                    return Ok(0);
                }
                // GNU resolves TOC-relative fields against this image's own
                // definition even when that definition is preemptible. LLD
                // requires PIC code instead; undefined imports still fail below.
                let dso = if !s.cx.common.lld && toc_relative(rtype) && s.flags() & GF_UNDEFINED_WEAK == 0 {
                    s.dso()
                } else if image_relative(rtype) {
                    s.pc_relative_dso(name)?
                } else if s.cx.common.pic && s.moves() {
                    // An absolute field narrower than a pointer, or one
                    // built in registers: no dynamic relocation fills it.
                    return Err(pic_error(
                        name,
                        s.cx.obj,
                        rtype,
                        s.si(),
                        "cannot be used in a position-independent output",
                    ));
                } else {
                    if s.cx.common.pic && s.cx.common.lld && s.gidx().is_some() {
                        // lld refuses one against a symbol the loader may bind.
                        let site = (s.cx.obj, rtype, s.si());
                        check_narrow_field(name, site, s.flags(), true, NarrowField::Accept)?;
                    }
                    s.dso()
                };
                if let Some(g) = dso {
                    let function = matches!(
                        s.cx.common.resolution.globals[g.index()].def,
                        Definition::Dynamic { sym_type: STT_FUNC | STT_GNU_IFUNC, .. }
                    );
                    if shared || (function && (A::V1 || !matches!(rtype, R_PPC64_REL32 | R_PPC64_REL64))) {
                        return Err(bald_error::unsupported(format!(
                            "{}: {} against `{}`, which a shared library defines, cannot \
                             be resolved at link time; recompile with -fPIC",
                            s.cx.obj.name,
                            name(rtype),
                            s.symbol_name()
                        )));
                    }
                    if !shared
                        && !s.cx.common.lld
                        && !image_relative(rtype)
                        && (s.cx.common.no_copy_reloc
                            || s.flags() & (GF_DYNAMIC | GF_RELAXABLE) == GF_DYNAMIC | GF_RELAXABLE)
                        && !function
                    {
                        out.loader_word(s, g);
                        return Ok(0);
                    }
                    // Data gets a copy; ELFv2 REL32/REL64 use the same
                    // canonical function entry as a read-only ADDR64 pointer.
                    out.import(g, ImportKind::AbsRef);
                    out.import(g, ImportKind::Direct);
                } else if let Some(g) = s.interposable()
                    && loader_weak_field(s, rtype)
                {
                    out.loader_word(s, g);
                }
            }
            R_PPC64_GOT16 | R_PPC64_GOT16_LO | R_PPC64_GOT16_HI | R_PPC64_GOT16_HA | R_PPC64_GOT16_DS
            | R_PPC64_GOT16_LO_DS | R_PPC64_GOT_PCREL34 => {
                if s.rela.r_addend == 0 {
                    out.got_address(s);
                } else {
                    out.got.push(GotEntry::AddrAt(
                        s.cx.file,
                        bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index),
                    ));
                    if let Some(global) = s.interposable() {
                        out.import(global, ImportKind::Got);
                    }
                }
            }
            _ if inline_plt(rtype) => {
                if let Some(global) = s.interposable() {
                    out.import(global, ImportKind::PltCall);
                } else {
                    out.got_address(s);
                    if s.cx.common.has_ifuncs
                        && let Some(target) =
                            bald_reloc_scan::ifunc_target(s.cx.obj, s.cx.global_flags, s.gidx(), s.target())
                    {
                        out.ifunc_targets.push(target);
                    }
                }
            }
            R_PPC64_GOT_DTPREL16_DS
            | R_PPC64_GOT_DTPREL16_LO_DS
            | R_PPC64_GOT_DTPREL16_HI
            | R_PPC64_GOT_DTPREL16_HA => {
                if s.rela.r_addend != 0 {
                    out.got.push(GotEntry::DtpOffAt(
                        s.cx.file,
                        bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index),
                    ));
                } else {
                    out.got.push(GotEntry::DtpOff(s.got_target()));
                }
                out.import_if(s.interposable(), ImportKind::Tls);
            }
            R_PPC64_GOT_TPREL16_HA
            | R_PPC64_GOT_TPREL16_LO_DS
            | R_PPC64_GOT_TPREL16_DS
            | R_PPC64_GOT_TPREL16_HI
            | R_PPC64_GOT_TPREL_PCREL34 => {
                if rtype == R_PPC64_GOT_TPREL16_HI
                    || ie_form(shared, interposable, shared || interposable || s.cx.common.lld || section.ie_markers())
                        == TlsForm::Keep
                {
                    out.got.push(if !s.cx.common.lld && s.rela.r_addend != 0 {
                        GotEntry::TpOffAt(
                            s.cx.file,
                            bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index),
                        )
                    } else {
                        if s.rela.r_addend != 0 {
                            anyhow::bail!("initial-exec TLS GOT relocation requires a zero addend");
                        }
                        GotEntry::TpOff(s.got_target())
                    });
                }
                out.import_if(s.interposable(), ImportKind::Tls);
            }
            R_PPC64_TLS => {}
            R_PPC64_GOT_TLSGD16
            | R_PPC64_GOT_TLSGD16_LO
            | R_PPC64_GOT_TLSGD16_HI
            | R_PPC64_GOT_TLSGD16_HA
            | R_PPC64_GOT_TLSGD_PCREL34 => {
                match gd_form(shared, interposable, section.markers(s.cx.obj)) {
                    TlsForm::Keep => out.got.push(GotEntry::TlsIndex(s.got_target())),
                    TlsForm::InitialExec => out.got.push(if !s.cx.common.lld && s.rela.r_addend != 0 {
                        GotEntry::TpOffAt(
                            s.cx.file,
                            bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index),
                        )
                    } else {
                        GotEntry::TpOff(s.got_target())
                    }),
                    TlsForm::LocalExec => {}
                }
                out.import_if(s.interposable(), ImportKind::Tls);
            }
            R_PPC64_GOT_TLSLD16
            | R_PPC64_GOT_TLSLD16_LO
            | R_PPC64_GOT_TLSLD16_HI
            | R_PPC64_GOT_TLSLD16_HA
            | R_PPC64_GOT_TLSLD_PCREL34 => {
                if ld_form(shared, section.markers(s.cx.obj)) == TlsForm::Keep {
                    out.got.push(GotEntry::TlsLdIndex);
                }
            }
            R_PPC64_TLSGD | R_PPC64_TLSLD => {
                let mut call = section.relaxed_call;
                call.marker(rtype, s.rela.r_offset, shared, interposable, || section.markers(s.cx.obj));
                section.relaxed_call = call;
            }
            _ if local_exec(rtype) => {
                if shared {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} against `{}` cannot be used when making a shared object; \
                         recompile with -fPIC",
                        s.cx.obj.name,
                        name(rtype),
                        s.symbol_name()
                    )));
                }
                s.local_exec(name)?;
            }
            _ if dtp_relative(rtype) => tls_not_in_dso(s, rtype)?,
            // Words an executable fills itself, as GNU ld does: lld has no
            // such relocations.
            R_PPC64_TPREL64 | R_PPC64_DTPMOD64 if !shared && !s.cx.common.lld && s.dso().is_none() => {}
            // GNU ld's dynamic TPREL64: symbolic for a variable the loader
            // binds, else this library's own (`bald_reloc_scan::tp_word`).
            R_PPC64_TPREL64 if !s.cx.common.lld => match s.interposable() {
                Some(global) => out.loader_word(s, global),
                None => {
                    out.absolute.push(bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index))
                }
            },
            R_PPC64_DTPMOD64 if !shared && !s.cx.common.lld => tls_not_in_dso(s, rtype)?,
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} against `{}` is not supported for ppc64",
                    s.cx.obj.name,
                    name(other),
                    s.symbol_name()
                )));
            }
        }
        Ok(0)
    }

    /// Imported absolute personalities use an indirect GOT encoding at emission.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, name, |rtype| match rtype {
            R_PPC64_ADDR64 => EhField::Indirect,
            R_PPC64_ADDR32 => EhField::Absolute,
            R_PPC64_REL64 | R_PPC64_REL32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}
