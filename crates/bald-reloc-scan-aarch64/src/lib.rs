//! AArch64 relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, an IRELATIVE target, a dynamic relocation — and a
//! refusal, by name, for every type the AArch64 writer does not carry out.

pub mod tls_models;

use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_types::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_GOT_PAGE,
    R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26,
    R_AARCH64_CONDBR19, R_AARCH64_GOT_LD_PREL19, R_AARCH64_GOTPCREL32, R_AARCH64_JUMP26, R_AARCH64_LD_PREL_LO19,
    R_AARCH64_LD64_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_LDST8_ABS_LO12_NC, R_AARCH64_LDST16_ABS_LO12_NC,
    R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_LDST128_ABS_LO12_NC, R_AARCH64_MOVW_PREL_G0,
    R_AARCH64_MOVW_PREL_G3, R_AARCH64_MOVW_SABS_G0, R_AARCH64_MOVW_SABS_G2, R_AARCH64_MOVW_UABS_G0,
    R_AARCH64_MOVW_UABS_G0_NC, R_AARCH64_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC, R_AARCH64_MOVW_UABS_G2,
    R_AARCH64_MOVW_UABS_G2_NC, R_AARCH64_MOVW_UABS_G3, R_AARCH64_NONE, R_AARCH64_PLT32, R_AARCH64_PREL16,
    R_AARCH64_PREL32, R_AARCH64_PREL64, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21,
    R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PAGE21,
    R_AARCH64_TLSGD_ADR_PREL21, R_AARCH64_TLSGD_MOVW_G0_NC, R_AARCH64_TLSGD_MOVW_G1,
    R_AARCH64_TLSIE_LD_GOTTPREL_PREL19, R_AARCH64_TLSIE_MOVW_GOTTPREL_G1, R_AARCH64_TLSLD_ADD_LO12_NC,
    R_AARCH64_TLSLD_ADR_PREL21, R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC, R_AARCH64_TLSLD_LDST128_DTPREL_LO12,
    R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC, R_AARCH64_TLSLD_MOVW_DTPREL_G2, R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC,
    R_AARCH64_TLSLE_LDST128_TPREL_LO12, R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC, R_AARCH64_TLSLE_MOVW_TPREL_G2,
    R_AARCH64_TSTBR14, SHF_WRITE,
};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{FileId, ObjectFile, SymbolId};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_output_apply_aarch64_rare as rare;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_RELAXABLE, NarrowField, ScanInputs, ScanResult,
    absolute_global, check_narrow_field, nocopy_object_word, pic_error, symbol_name, target_is_absolute,
};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};
use rustc_hash::FxHashSet;
use std::cell::Cell;

/// GOT and TLS decisions established before scanning an input file.
pub type Relaxation<'a> =
    (bool, Option<&'a FxHashSet<GotTarget>>, Option<&'a FxHashSet<GotTarget>>, Option<(&'a FxHashSet<GotTarget>, u64)>);

/// Scan one file's allocated relocations. `pie` matters only to refuse
/// references no dynamic relocation can fix up. `relax` turns GOT-load
/// relaxation on (no `--no-relax`); `far_got` names the targets an earlier
/// layout found a relaxed load of out of reach (see bald-got-reach), which
/// keep their slots.
pub fn scan_file_aarch64(
    context: &ScanInputs<'_>,
    (pie, lld, memtag, no_dynamic_linker): (bool, bool, bool, bool),
    (relax, far_got, initial_exec, tls_ie): Relaxation<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let pic = pie || context.common.shared;
    let mut arch = Aarch64 {
        tls_models: 0,
        pic,
        lld,
        no_dynamic_linker,
        relax,
        far_got,
        initial_exec,
        tls_ie,
        tagged: (memtag && obj.name_flags.memtag()).then(|| bald_aarch64_memtag::symbol_bits(obj)).transpose()?,
        first_global_info: (obj.first_global as u64) << 32,
        direct_symbol: Cell::new(u32::MAX),
        direct_needed: Cell::new(false),
        tls_ie_symbol: u32::MAX,
        tls_ie_local: false,
    };
    let mut result = scan_file(&mut arch, &context.common, file_idx, obj, placements)?;
    result.i386_tls_models = arch.tls_models;
    Ok(result)
}

/// A relocation's name, for the scan's diagnostics.
fn rtype_name(rtype: u32) -> String {
    bald_elf_reloc_names::rtype_name(bald_elf_types::Arch::Aarch64, rtype)
}

/// Non-alloc sections (debug info) resolve to link-time values only; their
/// relocations are applied but never create GOT/dynamic needs — skip them
/// without touching their relocation records (they are also exempt from
/// parse's symbol-index validation).
///
/// A reference to an STT_GNU_IFUNC symbol resolves to a canonical .iplt
/// stub whose .igot slot the resolver fills (IRELATIVE). A reference to a
/// symbol defined in a shared object becomes an import: a call routes
/// through the PLT (JUMP_SLOT), a GOT load through a GLOB_DAT slot.
struct Aarch64<'a> {
    tls_models: u8,
    /// A PIE or a shared library: the image moves as a whole.
    pic: bool,
    lld: bool,
    no_dynamic_linker: bool,
    relax: bool,
    far_got: Option<&'a FxHashSet<GotTarget>>,
    initial_exec: Option<&'a FxHashSet<GotTarget>>,
    tls_ie: Option<(&'a FxHashSet<GotTarget>, u64)>,
    tagged: Option<Vec<bool>>,
    first_global_info: u64,
    // Relative words share the same binding requirements. Repeated fields
    // naming one label need only one check; IFUNC collection still runs.
    direct_symbol: Cell<u32>,
    direct_needed: Cell<bool>,
    // The proof set is immutable during this file's scan. Repeated IE
    // pairs need one membership lookup; their addends remain independent.
    tls_ie_symbol: u32,
    tls_ie_local: bool,
}

struct Section<'a> {
    writable: bool,
    source: Option<(&'a ObjectFile<'a>, usize)>,
    bytes: Option<&'a [u8]>,
}
impl<'a> Section<'a> {
    #[inline]
    fn bytes(&mut self) -> Result<&'a [u8]> {
        if let Some(bytes) = self.bytes {
            return Ok(bytes);
        }
        let (object, index) = self.source.expect("IE section bytes require a TLS proof");
        let bytes = object.section_bytes(index)?;
        self.bytes = Some(bytes);
        Ok(bytes)
    }
}

impl RelocScan for Aarch64<'_> {
    type Class = u32;
    /// Whether the section is writable: there an ABS64 to an import stays
    /// a symbolic dynamic relocation, as in lld and GNU ld (and in any
    /// section under `-z notext`, `bald_reloc_scan::notext_words`).
    type Section<'a> = Section<'a>;

    #[inline(always)]
    fn section<'a>(&self, cx: &FileCx<'a>, shndx: usize, _: &'a Relocations<'a>) -> Result<Section<'a>> {
        Ok(Section {
            writable: cx.obj.sections[shndx].sh_flags & SHF_WRITE != 0 || cx.common.notext_words,
            source: self.tls_ie.map(|_| (cx.obj, shndx)),
            bytes: None,
        })
    }

    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        let inert = match rtype {
            R_AARCH64_PREL64 | R_AARCH64_PREL32 | R_AARCH64_PREL16 | R_AARCH64_CONDBR19 | R_AARCH64_TSTBR14 => {
                if !self.pic && (!cx.common.has_interposable || rela.r_info < self.first_global_info) {
                    true
                } else {
                    let symbol = rela.sym();
                    if symbol != self.direct_symbol.get() {
                        let needed = if let Some(global) = cx.global(symbol as usize) {
                            let flags = cx.global_flags[global.index()];
                            // `scan`'s refusals: in a PIE too, a weak
                            // reference the loader may bind (no DSO's).
                            self.pic
                                && (absolute_global(flags)
                                    || flags & (GF_INTERPOSABLE | GF_RELAXABLE) == GF_INTERPOSABLE
                                        && (!self.lld || cx.shared || flags & GF_DYNAMIC == 0))
                                || !cx.shared && flags & GF_DYNAMIC != 0
                        } else {
                            self.pic && cx.obj.symbols.get(symbol as usize).is_some_and(|s| s.is_abs())
                        };
                        self.direct_symbol.set(symbol);
                        self.direct_needed.set(needed);
                    }
                    !self.direct_needed.get()
                }
            }
            R_AARCH64_ADD_ABS_LO12_NC
            | R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC => {
                !cx.common.has_interposable
                    || rela.r_info < self.first_global_info
                    || cx.with_flag(cx.global(rela.sym() as usize), GF_INTERPOSABLE).is_none()
            }
            _ => false,
        };
        Ok((cx.has_ifuncs || !inert).then_some(rtype))
    }

    #[inline(always)]
    fn collect_ifunc(&self, rtype: u32) -> bool {
        !(580..=598).contains(&rtype)
    }

    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == R_AARCH64_ABS64
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, section: &mut Section<'_>, out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        if !self.lld
            && self.pic
            && !shared
            && matches!(rtype, R_AARCH64_ADR_PREL_LO21 | R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC)
            && !self.no_dynamic_linker
            && s.flags() & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
        {
            return Err(pc_relative_error(*s, shared));
        }
        match rtype {
            581..=594 => out.slot(GotEntry::AuthAddr(s.got_target()), s.interposable(), ImportKind::Got),
            595..=598 => {
                let weak = s.interposable().is_none()
                    && s.gidx().is_some_and(|id| s.cx.common.resolution.globals[id.index()].is_undefined_weak());
                if !weak {
                    out.slot(GotEntry::AuthTlsDesc(s.got_target()), s.interposable(), ImportKind::Tls);
                }
            }
            bald_aarch64_pauth::R_AARCH64_AUTH_ABS64 => {
                out.has_auth_data = true;
                out.absolute.push(bald_input_types::SectionRelocationId::from_usize_unchecked(s.shndx, s.index));
                out.absolute_word(s);
                let bytes = s.section_bytes()?;
                if (s.rela.r_offset as usize).checked_add(8).is_none_or(|end| end > bytes.len()) {
                    bail!("{}: R_AARCH64_AUTH_ABS64 has out-of-bounds offset", s.cx.obj.name);
                }
            }
            // ABS64 against an interposable symbol (an import, a
            // preemptible export, or a weak undefined one the loader may
            // still bind): a symbolic dynamic relocation (process-wide
            // pointer equality). In an executable's read-only data no
            // dynamic relocation may write it, so a DSO function there
            // takes a canonical PLT entry instead, and an object a copy
            // (but for GNU ld's `-z nocopyreloc`). GNU ld refuses such a
            // word naming a protected symbol, a text relocation too.
            R_AARCH64_ABS64 => {
                out.absolute_word(s);
                if !shared && let Some(global) = s.dso() {
                    if !section.writable && !nocopy_object_word(s.cx.common, global) {
                        out.import(global, ImportKind::Direct);
                    } else if !section.writable
                        || !self.lld && s.cx.common.notext_words && s.cx.obj.sections[s.shndx].sh_flags & SHF_WRITE == 0
                    {
                        out.import(global, ImportKind::TextWord);
                    }
                }
            }
            // An absolute field narrower than a pointer, or an address
            // built by a MOVW sequence: no dynamic relocation can fill
            // it, so a PIC image refuses anything that moves; an
            // executable gets a canonical PLT or a copy for an import.
            R_AARCH64_ABS32
            | R_AARCH64_ABS16
            | R_AARCH64_MOVW_UABS_G0
            | R_AARCH64_MOVW_UABS_G0_NC
            | R_AARCH64_MOVW_UABS_G1
            | R_AARCH64_MOVW_UABS_G1_NC
            | R_AARCH64_MOVW_UABS_G2
            | R_AARCH64_MOVW_UABS_G2_NC
            | R_AARCH64_MOVW_UABS_G3
            | R_AARCH64_MOVW_SABS_G0..=R_AARCH64_MOVW_SABS_G2 => {
                if self.pic && s.gidx().is_some() && !s.moves() {
                    let gnu = match rtype {
                        R_AARCH64_ABS32 | R_AARCH64_ABS16 => NarrowField::RefuseWeak,
                        R_AARCH64_MOVW_UABS_G0_NC
                        | R_AARCH64_MOVW_UABS_G1_NC
                        | R_AARCH64_MOVW_UABS_G2_NC
                        | R_AARCH64_MOVW_UABS_G3 => NarrowField::RefuseAll,
                        _ => NarrowField::Accept,
                    };
                    let site = (s.cx.obj, rtype, s.si());
                    check_narrow_field(rtype_name, site, s.flags(), self.lld, gnu)?;
                }
                let deferred = self.pic
                    && (!self.lld || rtype == R_AARCH64_ABS32 && s.cx.common.scripted)
                    && !matches!(
                        rtype,
                        R_AARCH64_MOVW_UABS_G0_NC
                            | R_AARCH64_MOVW_UABS_G1_NC
                            | R_AARCH64_MOVW_UABS_G2_NC
                            | R_AARCH64_MOVW_UABS_G3
                    )
                    && s.gidx().is_some_and(|g| {
                        matches!(
                            s.cx.common.resolution.globals[g.index()].def,
                            bald_resolve_types::Definition::LinkerDefined
                        ) || !self.lld
                            && matches!(
                                s.cx.common.resolution.globals[g.index()].def,
                                bald_resolve_types::Definition::Absolute { .. }
                            )
                    });
                if !deferred {
                    out.absolute_field(s, self.pic, rtype_name)?;
                }
            }
            // Low page bits need no fixup for a local target, but cannot
            // describe an arbitrary address selected by the runtime loader.
            R_AARCH64_ADD_ABS_LO12_NC
            | R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC
                if self.pic
                    && (!self.lld || shared || s.dso().is_none())
                    && s.interposable().is_some()
                    && (self.lld
                        || !(target_is_absolute(s.cx.obj, s.cx.common.resolution, s.flags(), s.gidx(), s.si())
                            || s.gidx().is_some_and(|g| {
                                matches!(
                                    s.cx.common.resolution.globals[g.index()].def,
                                    bald_resolve_types::Definition::Absolute { .. }
                                        | bald_resolve_types::Definition::LinkerDefined
                                )
                            })))
                    && s.flags() & GF_RELAXABLE == 0 =>
            {
                return Err(pc_relative_error(*s, shared));
            }
            // Relative words and adr/adrp reach their target PC-relatively:
            // a library cannot reach an interposable symbol that way, nor a
            // PIE an undefined one the loader may bind (GNU ld and lld refuse
            // both), and a PIC image cannot reach a fixed address (lld:
            // "cannot refer to absolute symbol").
            R_AARCH64_ADR_PREL_LO21
            | R_AARCH64_LD_PREL_LO19
            | R_AARCH64_ADR_PREL_PG_HI21
            | R_AARCH64_ADR_PREL_PG_HI21_NC
            | R_AARCH64_PREL64
            | R_AARCH64_PREL32
            | R_AARCH64_PREL16
            | R_AARCH64_MOVW_PREL_G0..=R_AARCH64_MOVW_PREL_G3
                if self.pic
                    && ((!self.lld || shared || s.dso().is_none())
                        && s.interposable().is_some()
                        && s.flags() & GF_RELAXABLE == 0
                        && !(!self.lld
                            && shared
                            && matches!(rtype, R_AARCH64_PREL32 | R_AARCH64_PREL64)
                            && s.cx.obj.sections[s.shndx].sh_flags & SHF_WRITE != 0
                            && s.gidx().is_some_and(|g| {
                                matches!(
                                    s.cx.common.resolution.globals[g.index()].def,
                                    bald_resolve_types::Definition::Section(_)
                                        | bald_resolve_types::Definition::Common { .. }
                                )
                            }))
                        || target_is_absolute(s.cx.obj, s.cx.common.resolution, s.flags(), s.gidx(), s.si())) =>
            {
                return Err(pc_relative_error(*s, shared));
            }
            // Executable code forms a symbol's address with a relative
            // word, adrp/add, or a direct load. Against a DSO import it must
            // supply that address out of the executable's own image: a
            // canonical PLT for a function, a copy relocation for data,
            // exactly as GNU ld does. Recorded as both, because Direct is
            // what creates the copy or the PLT entry and AbsRef is what
            // publishes the stub as the symbol's process-wide address.
            R_AARCH64_ADR_PREL_LO21
            | R_AARCH64_LD_PREL_LO19
            | R_AARCH64_ADR_PREL_PG_HI21
            | R_AARCH64_ADR_PREL_PG_HI21_NC
            | R_AARCH64_PREL64
            | R_AARCH64_PREL32
            | R_AARCH64_PREL16
            | R_AARCH64_MOVW_PREL_G0..=R_AARCH64_MOVW_PREL_G3
            | R_AARCH64_ADD_ABS_LO12_NC
            | R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC
                if !shared && let Some(dso) = s.dso() =>
            {
                out.import(dso, ImportKind::AbsRef);
                out.import(dso, ImportKind::Direct);
            }
            // Local-exec TLS: the thread pointer offset is fixed only in
            // the executable. The range is every MOVW, ADD and LDST form but
            // the 128-bit loads, numbered apart.
            R_AARCH64_TLSLE_MOVW_TPREL_G2..=R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC
            | R_AARCH64_TLSLE_LDST128_TPREL_LO12
            | R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC
                if shared && self.lld =>
            {
                return Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), "cannot be used in a shared library"));
            }
            R_AARCH64_TLSLE_MOVW_TPREL_G2..=R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC
            | R_AARCH64_TLSLE_LDST128_TPREL_LO12
            | R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC => s.local_exec(rtype_name)?,
            R_AARCH64_NONE
            | R_AARCH64_PREL64
            | R_AARCH64_PREL32
            | R_AARCH64_PREL16
            | R_AARCH64_ADR_PREL_LO21
            | R_AARCH64_LD_PREL_LO19
            | R_AARCH64_ADR_PREL_PG_HI21
            | R_AARCH64_ADR_PREL_PG_HI21_NC
            | R_AARCH64_MOVW_PREL_G0..=R_AARCH64_MOVW_PREL_G3
            | R_AARCH64_ADD_ABS_LO12_NC
            | R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC => {}
            // A local-dynamic variable's offset in its module's block: a
            // link-time constant, of a variable this module defines.
            bald_elf_types::R_AARCH64_TLS_DTPREL64
            | R_AARCH64_TLSLD_MOVW_DTPREL_G2..=R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC
            | R_AARCH64_TLSLD_LDST128_DTPREL_LO12
            | R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC => {
                s.module_tls_offset(|| rtype_name(rtype))?;
            }
            // TLS initial-exec: a GOT slot holds the TP-relative offset.
            // For a module-local thread-local it is a link-time constant;
            // an imported one needs a TLS_TPREL64 dynamic relocation. The
            // MOVW (large model) and literal-load (tiny) forms keep the
            // slot too, as in GNU ld.
            R_AARCH64_TLSIE_MOVW_GOTTPREL_G1..=R_AARCH64_TLSIE_LD_GOTTPREL_PREL19 => {
                self.tls_models |= 1;
                if rtype == bald_elf_types::R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21
                    && let Some((targets, limit)) = self.tls_ie
                {
                    if self.tls_ie_symbol != s.rela.sym() {
                        self.tls_ie_symbol = s.rela.sym();
                        self.tls_ie_local = targets.contains(&s.got_target());
                    }
                    let bounded = self.tls_ie_local
                        && u64::try_from(s.rela.r_addend)
                            .ok()
                            .and_then(|a| limit.checked_add(a))
                            .is_some_and(|n| n <= u64::from(u32::MAX));
                    if bounded && bald_aarch64_got_relax::tls_ie_pair(s.relas, s.index, section.bytes()?) {
                        // The proof covers both fields. Skipping the low
                        // relocation avoids repeating resolution and validation.
                        return Ok(1);
                    }
                }
                out.tp_offset(s);
            }
            // TLS local-dynamic: the module's tls_index pair, kept in a
            // shared library. An executable rewrites the sequence to
            // local-exec as GNU ld does, taking over its call. (GNU ld has
            // no large-model form either: TLSLD_MOVW_G1 and _G0_NC.)
            R_AARCH64_TLSLD_ADR_PREL21..=R_AARCH64_TLSLD_ADD_LO12_NC => {
                return local_dynamic(*s, out);
            }
            // TLS general-dynamic via TLSDESC (clang's default for -fpic).
            // A shared library keeps the 16-byte descriptor the loader
            // resolves via R_AARCH64_TLSDESC. An executable relaxes the
            // sequence: to initial-exec (a TP-offset GOT slot) for an
            // imported thread-local, or to local-exec (no GOT) otherwise.
            // Anchor the GOT need on ADR_PAGE21; the paired relocations
            // reference the same slot and dedup to it. An imported or
            // preemptible thread-local needs a dynsym entry in either mode:
            // symbolic R_AARCH64_TLSDESC in a library, or
            // R_AARCH64_TLS_TPREL64 in an executable.
            R_AARCH64_TLSDESC_ADR_PAGE21 => {
                self.tls_models |= 2;
                tls_descriptor(s, out, self.lld, self.initial_exec);
            }
            R_AARCH64_TLSDESC_LD64_LO12 | R_AARCH64_TLSDESC_ADD_LO12 | R_AARCH64_TLSDESC_CALL => {}
            // GNU ld alone (not lld) takes the tiny and large TLSDESC
            // models and the GOT-offset loads (bald-output-apply-aarch64-rare).
            rare::R_AARCH64_TLSDESC_LD_PREL19
            | rare::R_AARCH64_TLSDESC_ADR_PREL21
            | rare::R_AARCH64_TLSDESC_OFF_G1
            | rare::R_AARCH64_TLSDESC_OFF_G0_NC
                if !self.lld =>
            {
                self.tls_models |= 2;
                tls_descriptor(s, out, self.lld, self.initial_exec);
            }
            rare::R_AARCH64_TLSDESC_LDR | rare::R_AARCH64_TLSDESC_ADD if !self.lld => {}
            rare::R_AARCH64_MOVW_GOTOFF_G0_NC | rare::R_AARCH64_MOVW_GOTOFF_G1 | rare::R_AARCH64_LD64_GOTOFF_LO15
                if !self.lld =>
            {
                out.got_address(s);
            }
            // TLS general-dynamic, traditional dialect (gcc
            // -mtls-dialect=trad): a tls_index pair passed to
            // __tls_get_addr. A shared library keeps it (DTPMOD64 and
            // DTPREL64); an executable relaxes it as GNU ld does, to
            // initial-exec or local-exec as for TLSDESC, and the rewrite
            // takes over the `bl __tls_get_addr` after the sequence, which
            // then needs no PLT entry.
            R_AARCH64_TLSGD_ADR_PREL21
            | R_AARCH64_TLSGD_ADR_PAGE21
            | R_AARCH64_TLSGD_ADD_LO12_NC
            | R_AARCH64_TLSGD_MOVW_G1
            | R_AARCH64_TLSGD_MOVW_G0_NC => {
                self.tls_models |= 2;
                return general_dynamic(*s, out, self.initial_exec);
            }
            // A call to an imported function — or, in a shared library, to
            // a preemptible export of this library — routes through a PLT
            // entry so the loader can bind (and interpose) it; a call to a
            // non-preemptible local target stays direct. Keyed on
            // interposable_gidx so intra-DSO calls to exported functions
            // stay interposable (LD_PRELOAD, operator-new replacement).
            R_AARCH64_JUMP26 | R_AARCH64_CALL26 | R_AARCH64_CONDBR19 | R_AARCH64_TSTBR14 | R_AARCH64_PLT32 => {
                if s.cx.common.lld {
                    s.not_absolute(rtype_name)?;
                } else if matches!(rtype, R_AARCH64_CONDBR19 | R_AARCH64_TSTBR14) {
                    conditional_branch_target(s)?;
                }
                out.call(s);
            }
            // GOT-relative: the code loads the symbol's address from a
            // GOT slot. For a locally defined non-preemptible target the
            // writer stores the absolute address (or a RELATIVE reloc in a
            // PIE); for an import *or a preemptible export of this shared
            // library* (e.g. a vague-linkage vtable), a GLOB_DAT slot the
            // loader fills — so the address can be interposed and stays
            // consistent process-wide. Keyed on interposable_gidx, not just
            // DSO imports, or the vtable's GOT slot goes unrelocated.
            // `--no-relax`, or a target out of ADRP's reach from some
            // relaxed site in an earlier layout, keeps every slot.
            // A literal load of the slot (`-mcmodel=tiny -fpic`): never
            // relaxed, as in GNU ld and lld.
            R_AARCH64_GOT_LD_PREL19 | R_AARCH64_GOTPCREL32 => out.got_address(s),
            R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_LD64_GOTPAGE_LO15 => {
                let target = s.got_target();
                if !self.relax || self.far_got.is_some_and(|far| far.contains(&target)) || !self.relaxed(s)? {
                    out.got.push(GotEntry::Addr(target));
                } else if rtype == R_AARCH64_ADR_GOT_PAGE
                    && let GotTarget::Global(id) = target
                    && s.cx.common.gnu_got_exports.is_some_and(|exports| exports.contains(&id))
                {
                    let pending = out.gnu_relaxed_got.get_or_insert_with(Default::default);
                    if pending.last() != Some(&id) {
                        pending.push(id);
                    }
                }
                out.import_if(s.interposable(), ImportKind::Got);
            }
            other => bail!("{}: unsupported aarch64 relocation R_AARCH64_<{other}>", s.cx.obj.name),
        }
        Ok(0)
    }

    /// An absolute personality pointer, from non-PIC code, to an import
    /// needs a canonical PLT entry.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match rtype {
            R_AARCH64_ABS64 | R_AARCH64_ABS32 => EhField::Absolute,
            R_AARCH64_PREL64 | R_AARCH64_PREL32 => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}

impl Aarch64<'_> {
    /// Whether the scan relaxes this GOT load (bald-aarch64-got-relax).
    fn relaxed(&self, s: &Site<'_>) -> Result<bool> {
        if self.tagged.as_ref().is_some_and(|tagged| tagged[s.si()]) {
            return Ok(false);
        }
        let direct = s.gidx().map(|_| {
            let base = if self.pic { GF_BASE_REL } else { 0 };
            s.flags() & (GF_RELAXABLE | base | GF_IFUNC | GF_INTERPOSABLE) == GF_RELAXABLE | base
        });
        let section = s.section_bytes()?;
        let symbol = &s.cx.obj.symbols[s.si()];
        Ok(bald_aarch64_got_relax::relaxed(s.relas, s.index, section, symbol, direct, self.pic))
    }
}

/// A PC-relative reference a PIC image cannot carry out: to a symbol the
/// loader may interpose (from a library), or to a fixed address.
#[cold]
fn pc_relative_error(s: Site<'_>, shared: bool) -> anyhow::Error {
    if s.interposable().is_some() {
        return pic_error(
            rtype_name,
            s.cx.obj,
            s.rtype(),
            s.si(),
            if shared {
                "cannot bind to a preemptible symbol in a shared library"
            } else {
                "cannot bind to an undefined symbol the loader may bind"
            },
        );
    }
    bald_error::unsupported(format!(
        "{}: {} cannot refer to absolute symbol `{}` in a position-independent output",
        s.cx.obj.name,
        rtype_name(s.rtype()),
        symbol_name(s.cx.obj, s.si()),
    ))
}

/// A traditional general-dynamic relocation's demands, and how many
/// relocations after it an executable's rewrite consumes. Out of line, and
/// given the site by value: borrowing it here would make the loop build
/// every relocation's site in memory.
#[cold]
#[inline(never)]
fn general_dynamic(s: Site<'_>, out: &mut Demands, initial_exec: Option<&FxHashSet<GotTarget>>) -> Result<usize> {
    let merged = mixed_ie(&s, initial_exec);
    if merged {
        out.tp_offset(&s);
    } else {
        out.general_dynamic(&s);
    }
    if s.shared() && !merged {
        return Ok(0);
    }
    let consumed = tlsgd_relaxable(&s, s.rtype())?;
    // GNU retains the original call's PLT demand in a shared GD-to-IE link,
    // although its writer replaces that call with MRS/ADD.
    Ok(if s.shared() { 0 } else { consumed })
}

/// A local-dynamic relocation's demands, and how many relocations after it
/// an executable's rewrite consumes (see `tlsgd_relaxable`). Out of line,
/// as `general_dynamic`.
#[cold]
#[inline(never)]
fn local_dynamic(s: Site<'_>, out: &mut Demands) -> Result<usize> {
    if s.shared() {
        out.got.push(GotEntry::TlsLdIndex);
        return Ok(0);
    }
    tlsgd_relaxable(&s, s.rtype())
}

/// Check that an executable's general- or local-dynamic sequence has the
/// shape GNU ld rewrites, and return how many relocations after `s` its
/// rewrite takes over: the `__tls_get_addr` call after the sequence's last
/// relocation, which then needs no PLT entry. The rewrite writes at fixed
/// distances from that relocation, so the call must sit there: right after
/// it, but two instructions on in the large sequence (GNU ld asks the same,
/// but for the small sequence's initial-exec form; compilers emit the call
/// right after).
fn tlsgd_relaxable(s: &Site<'_>, rtype: u32) -> Result<usize> {
    let is = |at: usize, rtype: u32, distance: u64| {
        s.relas.get(s.index + at).is_some_and(|r| {
            r.rtype() == rtype
                && r.r_offset == s.rela.r_offset + distance
                && (rtype != R_AARCH64_CALL26
                    || (s.cx.obj.symbols.get(SymbolId::from_u32(r.sym()).index()))
                        .is_some_and(|symbol| s.cx.obj.sym_name(symbol) == b"__tls_get_addr"))
        })
    };
    let (ok, consumed) = match rtype {
        R_AARCH64_TLSGD_ADR_PREL21
        | R_AARCH64_TLSGD_ADD_LO12_NC
        | R_AARCH64_TLSLD_ADR_PREL21
        | R_AARCH64_TLSLD_ADD_LO12_NC => (is(1, R_AARCH64_CALL26, 4), 1),
        R_AARCH64_TLSGD_MOVW_G1 => (is(1, R_AARCH64_TLSGD_MOVW_G0_NC, 4) && is(2, R_AARCH64_CALL26, 12), 0),
        R_AARCH64_TLSGD_MOVW_G0_NC => (is(1, R_AARCH64_CALL26, 8), 1),
        _ => (true, 0),
    };
    if !ok {
        bail!(
            "{}: unrecognized {} code sequence for {} (cannot relax): {} is not followed by \
             a call to __tls_get_addr",
            s.cx.obj.name,
            if rtype < R_AARCH64_TLSLD_ADR_PREL21 { "TLSGD" } else { "TLSLD" },
            symbol_name(s.cx.obj, s.si()),
            rtype_name(rtype)
        );
    }
    Ok(consumed)
}

// GNU preserves descriptors for undefined weak TLS: the loader's undefweak
// resolver returns a null address, which an initial-exec slot cannot express.
fn tls_descriptor(s: &Site<'_>, out: &mut Demands, lld: bool, initial_exec: Option<&FxHashSet<GotTarget>>) {
    if mixed_ie(s, initial_exec) {
        out.tp_offset(s);
    } else if !lld
        && s.interposable().is_some()
        && s.gidx().is_some_and(|id| s.cx.common.resolution.globals[id.index()].is_undefined_weak())
    {
        out.slot(GotEntry::TlsDesc(s.got_target()), s.interposable(), ImportKind::Tls);
    } else {
        out.tls_descriptor(s);
    }
}

// An undefined weak descriptor must keep the loader's null-result resolver.
fn mixed_ie(s: &Site<'_>, targets: Option<&FxHashSet<GotTarget>>) -> bool {
    targets.is_some_and(|targets| targets.contains(&s.got_target()))
        && !s.gidx().is_some_and(|id| s.cx.common.resolution.globals[id.index()].is_undefined_weak())
}

/// GNU ld refuses a conditional branch (TBZ, CBZ, B.cond) to a strongly
/// undefined symbol, whose PLT entry a short branch may not reach.
#[cold]
fn conditional_branch_target(s: &Site<'_>) -> Result<()> {
    let Some(id) = s.gidx() else { return Ok(()) };
    let global = &s.cx.common.resolution.globals[id.index()];
    let undefined = match global.def {
        bald_resolve_types::Definition::WeakUndef | bald_resolve_types::Definition::DeferredUndef => true,
        bald_resolve_types::Definition::Dynamic { source, .. } => source.dso().is_none(),
        bald_resolve_types::Definition::Section(_)
        | bald_resolve_types::Definition::Common { .. }
        | bald_resolve_types::Definition::LinkerDefined
        | bald_resolve_types::Definition::Absolute { .. }
        | bald_resolve_types::Definition::DiscardedCommon { .. } => false,
    };
    if undefined && global.strong_reference().is_some() {
        let name = String::from_utf8_lossy(global.name());
        anyhow::bail!("{}: conditional branch to undefined symbol `{name}' not allowed", s.cx.obj.name);
    }
    Ok(())
}
