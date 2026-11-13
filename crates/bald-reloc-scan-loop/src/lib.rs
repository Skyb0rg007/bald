//! The relocation-scan loop every ELF target shares, and the vocabulary its
//! per-target parts speak.
//!
//! Each target classifies placed relocations, validates support, resolves
//! symbols, and requests IFUNC stubs, GOT/PLT slots and dynamic symbols.
//! [`RelocScan`] hooks specialize [`scan_file`]'s shared loop by target;
//! its small inline hooks use no dynamic dispatch.
//!
//! The order of the loop's steps is part of the contract: demands are pushed
//! in relocation order (first occurrences decide the link-wide slot order),
//! and a relocation's checks run in a fixed order, so the first refusal a
//! malformed input meets is the same on every run.
use bald_got_types::{GotEntry, GotTarget};
pub mod demands;
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_types::SHF_ALLOC;
use bald_input_types::{FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{
    GF_DYNAMIC, GF_INTERPOSABLE, GF_UNDEFINED_WEAK, ScanCommonInputs, ScanResult, absolute_global, absolute_pc_error,
    ifunc_target, pic_error, target_moves, target_of,
};
use demands::Demands;
use std::ops::Range;
const R_PPC64_GOT_PCREL34: u32 = 133;
/// What a target does with a reference to an STT_GNU_IFUNC symbol.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ifunc {
    /// Ask for its canonical stub and IRELATIVE slot, from every scanned
    /// section (debug sections included, for a target that scans them).
    Collect,
    /// The same, from allocated sections only.
    CollectAllocated,
    /// Refuse it: the target's psABI has no IRELATIVE for a loader to run a
    /// resolver with. The name is the target's, for the message.
    Refuse(&'static str),
}
/// Target scan hooks run in order: classify, absolute-site collection, resolves,
/// symbol lookup, IFUNC policy, then scan with the resolved Site.
pub trait RelocScan {
    /// What `classify` makes of a relocation type, for the later hooks.
    type Class: Copy;
    /// State `section` builds once per scanned section.
    type Section<'a>;
    /// Scan relocations of non-allocated (debug) sections too, which
    /// `classify` then sees with `alloc == false`. Otherwise those sections
    /// are skipped without reading their relocations.
    const DEBUG: bool = false;
    /// The IFUNC policy.
    const IFUNC: Ifunc = Ifunc::Collect;
    /// Authenticated pointers call their resolver directly, without a canonical IPLT.
    #[inline(always)]
    fn collect_ifunc(&self, _class: Self::Class) -> bool {
        true
    }
    /// Per-section state, before the section's first relocation.
    fn section<'a>(&self, cx: &FileCx<'a>, shndx: usize, relas: &'a Relocations<'a>) -> Result<Self::Section<'a>>;
    /// The relocation class, None to skip, or an unconditional refusal.
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<Self::Class>>;
    /// Is this an absolute pointer-sized word, whose site layout and the
    /// writers revisit for RELATIVE and symbolic dynamic relocations? Asked
    /// only in allocated sections.
    fn absolute(&self, class: Self::Class) -> bool;
    /// Whether scan can need the symbol; false skips its lookup.
    #[inline(always)]
    fn resolves(&self, _cx: &FileCx<'_>, _class: Self::Class) -> bool {
        true
    }
    /// Record what the relocation needs. Returns how many of the
    /// relocations that follow it it has consumed (a relaxed TLS sequence's
    /// call), which the loop then skips entirely.
    fn scan(
        &mut self,
        class: Self::Class,
        site: &Site<'_>,
        section: &mut Self::Section<'_>,
        out: &mut Demands,
    ) -> Result<usize>;
    /// Scan a `.eh_frame` section's relocations, which the loop otherwise
    /// leaves to the frame parser.
    #[inline]
    fn eh_frame(&mut self, _cx: &FileCx<'_>, _shndx: usize, _out: &mut Demands) -> Result<()> {
        Ok(())
    }
    #[inline]
    fn finish(&mut self, _cx: &FileCx<'_>, _out: &mut Demands) -> Result<()> {
        Ok(())
    }
}
/// The file being scanned, and the link-wide inputs.
#[derive(Clone, Copy)]
pub struct FileCx<'a> {
    pub common: &'a ScanCommonInputs<'a>,
    pub file: FileId,
    pub obj: &'a ObjectFile<'a>,
    /// The file's globals, by symbol index from `obj.first_global`.
    pub globals: &'a [GlobalId],
    /// Copies of `common`'s per-relocation inputs, one load closer.
    pub global_flags: &'a [u8],
    pub shared: bool,
    pub has_ifuncs: bool,
}
impl<'a> FileCx<'a> {
    #[inline]
    pub fn new(common: &'a ScanCommonInputs<'a>, file: FileId, obj: &'a ObjectFile<'a>) -> Self {
        FileCx {
            common,
            file,
            obj,
            globals: common.resolution.file_globals[file.index()],
            global_flags: common.global_flags,
            shared: common.shared,
            has_ifuncs: common.has_ifuncs,
        }
    }
    /// The global symbol `si` names: `None` for a local or an out-of-range
    /// index.
    #[inline(always)]
    pub fn global(&self, si: usize) -> Option<GlobalId> {
        // `globals` has one entry per symbol from `first_global` on, so its
        // bound is the symbol table's.
        let index = si.checked_sub(self.obj.first_global)?;
        self.globals.get(index).copied()
    }

    /// `global` if that global has `flag` set.
    #[inline(always)]
    pub fn with_flag(&self, global: Option<GlobalId>, flag: u8) -> Option<GlobalId> {
        global.filter(|g| self.global_flags[g.index()] & flag != 0)
    }

    /// Symbol `si`'s name, for diagnostics.
    #[cold]
    pub fn symbol_name(&self, si: usize) -> String {
        self.obj.sym_display_name(si).into_owned()
    }
}

/// One relocation. Its symbol is looked up when asked for, not before: the
/// loop runs once per relocation, and what a target does not ask for (most
/// relocations need only part of it) must cost nothing.
///
/// Keep it in registers: pass it by value to helpers that are not inlined,
/// never by reference, or every relocation pays for spilling it.
#[derive(Clone, Copy)]
pub struct Site<'a> {
    pub cx: &'a FileCx<'a>,
    pub shndx: usize,
    /// The section's relocations, and this one's index among them.
    pub relas: &'a Relocations<'a>,
    pub index: usize,
    pub rela: &'a Rela,
    /// Whether the section is allocated (only targets that scan debug
    /// sections see `false`).
    pub alloc: bool,
}

impl Site<'_> {
    #[inline(always)]
    pub fn shared(&self) -> bool {
        self.cx.shared
    }

    /// The relocation's type as the object has it.
    #[inline(always)]
    pub fn rtype(&self) -> u32 {
        self.rela.rtype()
    }

    /// The symbol's index in the object.
    #[inline(always)]
    pub fn si(&self) -> usize {
        SymbolId::from_u32(self.rela.sym()).index()
    }

    /// The symbol's file-qualified identity.
    #[inline(always)]
    pub fn target(&self) -> InputSymbolId {
        InputSymbolId::new(self.cx.file, SymbolId::from_u32(self.rela.sym()))
    }

    /// The global the symbol names; `None` for a local.
    #[inline(always)]
    pub fn gidx(&self) -> Option<GlobalId> {
        self.cx.global(self.si())
    }

    /// The global's `GF_*` flags; 0 for a local.
    #[inline(always)]
    pub fn flags(&self) -> u8 {
        self.gidx().map_or(0, |g| self.cx.global_flags[g.index()])
    }

    /// Whether the symbol is a local `SHN_ABS` one: a fixed number.
    #[inline(always)]
    fn absolute_local(&self) -> bool {
        self.cx.obj.symbols.get(self.si()).is_some_and(|s| s.is_abs())
    }

    /// The global, if a shared library defines it.
    #[inline(always)]
    pub fn dso(&self) -> Option<GlobalId> {
        self.cx.with_flag(self.gidx(), GF_DYNAMIC)
    }

    /// Refuse a local-dynamic offset in this module's TLS block (DTPREL,
    /// LDO) against a variable another module defines: it has no link-time
    /// value, and GNU ld refuses it ("unresolvable ... relocation").
    #[inline]
    pub fn module_tls_offset(&self, rtype: impl FnOnce() -> String) -> anyhow::Result<()> {
        match self.dso() {
            None => Ok(()),
            Some(_) => Err(Self::unresolvable_tls(self.cx.obj, self.si(), &rtype())),
        }
    }

    #[cold]
    #[inline(never)]
    fn unresolvable_tls(obj: &ObjectFile, si: usize, rtype: &str) -> anyhow::Error {
        anyhow::anyhow!(
            "{}: unresolvable {rtype} relocation against symbol `{}`, a thread-local \
             another module defines: local-dynamic access needs one of this module's own",
            obj.name,
            bald_reloc_scan::symbol_name(obj, si)
        )
    }

    /// The global, if it is imported or an export the loader may preempt.
    #[inline(always)]
    pub fn interposable(&self) -> Option<GlobalId> {
        self.cx.with_flag(self.gidx(), GF_INTERPOSABLE)
    }

    /// The GOT entry key for the symbol.
    #[inline(always)]
    pub fn got_target(&self) -> GotTarget {
        target_of(self.gidx(), self.target())
    }

    /// Does the target's address move with the load address?
    #[inline(always)]
    pub fn moves(&self) -> bool {
        target_moves(self.cx.obj, self.cx.global_flags, self.gidx(), self.si())
    }

    /// The symbol's name, for diagnostics.
    #[inline(always)]
    pub fn symbol_name(&self) -> String {
        self.cx.symbol_name(self.si())
    }

    /// The section's contents.
    #[inline(always)]
    pub fn section_bytes(&self) -> Result<&[u8]> {
        self.cx.obj.section_bytes(self.shndx)
    }

    /// Refuse a reference relative to the PC or to the GOT, bound locally,
    /// that a PIE or a shared library would resolve against an object's
    /// absolute symbol: it would land at the load address plus the value.
    /// lld refuses these ("cannot refer to absolute symbol"); `--defsym`
    /// values are left alone, as lld leaves script-defined ones. `name` is
    /// the target's relocation-name table.
    #[inline(always)]
    pub fn not_absolute(&self, name: fn(u32) -> String) -> Result<()> {
        let absolute = match self.gidx() {
            Some(g) => absolute_global(self.cx.global_flags[g.index()]),
            None => self.absolute_local(),
        };
        if self.cx.common.pic && absolute {
            return Err(absolute_pc_error(name, self.cx.obj, self.rtype(), self.si()));
        }
        Ok(())
    }

    /// `not_absolute`, and refuse too, in a shared library, a reference
    /// relative to the PC or to the GOT that names a symbol the loader may
    /// bind elsewhere: only a GOT slot or a PLT entry reaches that one, and
    /// a link-time offset would tie the code to this image's definition, or
    /// to nothing. lld refuses these ("recompile with -fPIC").
    #[inline(always)]
    pub fn not_preemptible(&self, name: fn(u32) -> String) -> Result<()> {
        self.pc_relative_dso(name).map(drop)
    }

    /// `not_preemptible`, then the global if a shared library defines it,
    /// from the one look at its flags.
    #[inline(always)]
    pub fn pc_relative_dso(&self, name: fn(u32) -> String) -> Result<Option<GlobalId>> {
        let Some(g) = self.gidx() else {
            if self.cx.common.pic && self.absolute_local() {
                return Err(absolute_pc_error(name, self.cx.obj, self.rtype(), self.si()));
            }
            return Ok(None);
        };
        let flags = self.cx.global_flags[g.index()];
        if self.cx.common.pic && absolute_global(flags) {
            return Err(absolute_pc_error(name, self.cx.obj, self.rtype(), self.si()));
        }
        if self.shared() && flags & (GF_INTERPOSABLE | bald_reloc_scan::GF_RELAXABLE) == GF_INTERPOSABLE {
            return Err(preemptible_error(name, self.cx.obj, self.rtype(), self.si()));
        }
        if self.cx.common.pic
            && !self.shared()
            && flags & (GF_INTERPOSABLE | GF_UNDEFINED_WEAK) == (GF_INTERPOSABLE | GF_UNDEFINED_WEAK)
        {
            return Err(pic_error(
                name,
                self.cx.obj,
                self.rtype(),
                self.si(),
                "cannot bind directly to a loader-bound weak symbol in a position-independent output",
            ));
        }
        Ok((flags & GF_DYNAMIC != 0).then_some(g))
    }

    /// Executable local-exec can bind its own TLS or a locally resolved weak.
    /// LLD rejects loader-bound weak references in PIE; imported definitions
    /// require a dynamic TLS access in either personality.
    #[inline(always)]
    pub fn local_exec(&self, name: fn(u32) -> String) -> Result<()> {
        if self.cx.common.lld && self.cx.common.pic && !self.cx.shared && self.interposable().is_some() {
            return Err(pic_error(
                name,
                self.cx.obj,
                self.rtype(),
                self.si(),
                "cannot bind to a preemptible thread-local in a PIE",
            ));
        }
        match self.dso() {
            Some(_) => Err(bald_reloc_scan::local_exec_error(name, self.cx.obj, self.rtype(), self.si())),
            None => Ok(()),
        }
    }
}

#[cold]
#[inline(never)]
fn preemptible_error(name: fn(u32) -> String, obj: &ObjectFile, rtype: u32, si: usize) -> anyhow::Error {
    pic_error(name, obj, rtype, si, "cannot bind to a preemptible symbol in a shared library")
}

/// What a relocation in `.eh_frame` does with its symbol, for
/// [`scan_eh_frame`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EhField {
    /// An imported absolute personality rewritten through its GOT slot.
    Indirect,
    /// An absolute address: a personality routine or LSDA pointer encoded
    /// `absptr`/`udata`/`sdata`, or a non-PIC object's `pc_begin`.
    Absolute,
    /// Relative to the field.
    PcRelative,
    /// Anything else (label-difference arithmetic, R_*_NONE): no symbol
    /// address the link has to provide.
    Other,
}

/// The [`RelocScan::eh_frame`] every target with a writable `.eh_frame`
/// relocation set shares. The frame writer applies these relocations
/// itself, and `.eh_frame` is read-only, so none of them can become a
/// dynamic relocation: like lld, a position-independent output refuses an
/// absolute pointer to anything that moves ("recompile with -fPIC"), and a
/// shared library a PC-relative one to a symbol the loader may preempt. An
/// executable's import gets a canonical PLT entry or a copy, as for any
/// direct reference, so the field has an address to hold. `field` sorts the
/// target's relocation types; `name` names them for the messages.
///
/// Only globals are looked at here. Nearly every relocation names a local
/// (an FDE's function or LSDA), which has its address in this image; the
/// frame writer, which classifies every field anyway, refuses a local an
/// absolute field cannot hold in a PIC image. Sixteen relocations are tested
/// with one compare of their largest `r_info`, which carries the symbol in
/// its high half.
///
/// Out of line: inlined into [`scan_sections`] it changed how the main
/// relocation loop compiled, which cost more than the call.
#[inline(never)]
pub fn scan_eh_frame(
    cx: &FileCx<'_>,
    shndx: usize,
    out: &mut Demands,
    name: fn(u32) -> String,
    field: impl Fn(u32) -> EhField,
) -> Result<()> {
    let relas = cx.obj.relas_for(shndx)?;
    // Below this, `r_info` names a local symbol.
    let first_global = (cx.obj.first_global as u64) << 32;
    let mut relative_fields = None;
    let mut scan = |range: std::ops::Range<usize>| -> Result<()> {
        for index in range {
            if relas.at(index).r_info >= first_global
                || cx.common.pic
                    && !cx.common.lld
                    && bald_eh_frame_policy::absolute_cfi(cx.obj.e_machine, relas.at(index).rtype())
            {
                let field = field(relas.at(index).rtype());
                eh_frame_relocation(cx, shndx, relas, index, (field, &mut relative_fields), name, out)?;
            }
        }
        Ok(())
    };
    let chunks = relas.len() / 16;
    for chunk in 0..chunks {
        let rela = relas.slice(chunk * 16..(chunk + 1) * 16);
        let largest = rela.iter().fold(0, |largest, rela| largest.max(rela.r_info));
        if largest >= first_global
            || cx.common.pic
                && !cx.common.lld
                && rela.iter().any(|r| bald_eh_frame_policy::absolute_cfi(cx.obj.e_machine, r.rtype()))
        {
            scan(chunk * 16..(chunk + 1) * 16)?;
        }
    }
    scan(chunks * 16..relas.len())
}

/// One `.eh_frame` relocation that may need something: see
/// [`scan_eh_frame`].
#[cold]
#[inline(never)]
pub fn eh_frame_relocation(
    cx: &FileCx<'_>,
    shndx: usize,
    relas: &Relocations<'_>,
    index: usize,
    field: (EhField, &mut Option<Vec<u64>>),
    name: fn(u32) -> String,
    out: &mut Demands,
) -> Result<()> {
    let (field, relative_fields) = field;
    let site = Site { cx, shndx, relas, index, rela: &relas.at(index), alloc: true };
    match field {
        EhField::Indirect if site.dso().is_some() => {
            if site.rela.r_addend == 0 {
                out.got_address(&site);
            } else {
                out.got.push(GotEntry::AddrAt(
                    cx.file,
                    bald_input_types::SectionRelocationId::from_usize_unchecked(shndx, index),
                ));
                if let Some(global) = site.interposable() {
                    out.import(global, ImportKind::Got);
                }
            }
            Ok(())
        }
        EhField::Absolute | EhField::Indirect => {
            let mut pic = cx.common.pic;
            if pic
                && !cx.common.lld
                && bald_eh_frame_policy::converted_field(
                    cx.obj,
                    shndx,
                    *site.rela,
                    cx.common.resolution,
                    cx.globals,
                    relative_fields,
                )?
            {
                pic = false;
            }
            if pic && !cx.common.lld && bald_eh_frame_policy::absolute_cfi(cx.obj.e_machine, site.rtype()) {
                if site.moves() || site.interposable().is_some() {
                    out.absolute.push(SectionRelocationId::from_usize_unchecked(shndx, index));
                    out.absolute_word(&site);
                }
                return Ok(());
            }
            out.absolute_field(&site, pic, name)
        }
        EhField::PcRelative => out.pc_relative(&site, name),
        EhField::Other => Ok(()),
    }
}

/// Scan one file: what its relocations need from the link.
#[inline]
pub fn scan_file<A: RelocScan>(
    arch: &mut A,
    common: &ScanCommonInputs<'_>,
    file: FileId,
    obj: &ObjectFile<'_>,
    placements: &[Placement],
) -> Result<ScanResult> {
    let cx = FileCx::new(common, file, obj);
    let mut out = Demands::new();
    scan_sections(arch, &cx, placements, 0..placements.len(), &mut out)?;
    arch.finish(&cx, &mut out)?;
    Ok(if common.defer_global_got { out.finish_for_got_merge(common.resolution.globals.len()) } else { out.finish() })
}

/// Scan the file's sections in `sections` (indices into `placements`) into
/// `out`. Scanning consecutive ranges into separate `Demands` and
/// concatenating them in order gives what one scan of all of them would.
#[inline]
pub fn scan_sections<A: RelocScan>(
    arch: &mut A,
    cx: &FileCx<'_>,
    placements: &[Placement],
    sections: Range<usize>,
    out: &mut Demands,
) -> Result<()> {
    for (shndx, placement) in sections.clone().zip(&placements[sections]) {
        if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
            continue;
        }
        if placement.out_sec == EH_FRAME_SEC {
            arch.eh_frame(cx, shndx, out)?;
            continue;
        }
        let alloc = cx.common.section_flags[placement.out_sec.output_index()] & SHF_ALLOC != 0;
        if !A::DEBUG && !alloc {
            continue;
        }
        let relas = cx.obj.relas_for(shndx)?;
        let mut section = arch.section(cx, shndx, relas)?;
        // Most links have no IFUNC: they get a copy of the loop without the
        // check, and the copy with it stays out of their way.
        if cx.has_ifuncs {
            scan_relocations_with_ifuncs(arch, cx, shndx, relas, alloc, &mut section, out)?;
        } else {
            scan_relocations::<A, false>(arch, cx, shndx, relas, alloc, &mut section, out)?;
        }
    }
    Ok(())
}

#[inline(never)]
fn scan_relocations_with_ifuncs<'a, A: RelocScan>(
    arch: &mut A,
    cx: &'a FileCx<'a>,
    shndx: usize,
    relas: &'a Relocations<'a>,
    alloc: bool,
    section: &mut A::Section<'a>,
    out: &mut Demands,
) -> Result<()> {
    scan_relocations::<A, true>(arch, cx, shndx, relas, alloc, section, out)
}

/// One section's relocations. `IFUNCS`: the link has an IFUNC.
#[inline(always)]
fn scan_relocations<'a, A: RelocScan, const IFUNCS: bool>(
    arch: &mut A,
    cx: &'a FileCx<'a>,
    shndx: usize,
    relas: &'a Relocations<'a>,
    alloc: bool,
    section: &mut A::Section<'a>,
    out: &mut Demands,
) -> Result<()> {
    let (mut decoded, mut index) = (std::mem::MaybeUninit::uninit(), 0);
    while index < relas.len() {
        let rela = relas.at_with_scratch(index, &mut decoded);
        let Some(class) = arch.classify(cx, rela, alloc)? else {
            index += 1;
            continue;
        };
        if (!A::DEBUG || alloc) && arch.absolute(class) {
            out.absolute.push(SectionRelocationId::from_usize_unchecked(shndx, index));
        }
        if !arch.resolves(cx, class) {
            index += 1;
            continue;
        }
        let site = Site { cx, shndx, relas, index, rela, alloc };
        if IFUNCS
            && arch.collect_ifunc(class)
            && !(cx.obj.e_machine == bald_elf_types::EM_ARM && !cx.common.lld && cx.common.pic && arch.absolute(class))
            && !((matches!(
                cx.obj.e_machine,
                bald_elf_types::EM_386 | bald_elf_types::EM_X86_64 | bald_elf_types::EM_ARM | bald_elf_types::EM_RISCV
            ) || cx.obj.e_machine == bald_elf_types::EM_PPC64
                && cx.obj.e_flags & 3 == 2
                && site.flags() & bald_reloc_scan::GF_RELAXABLE == 0)
                && arch.absolute(class)
                && site.gidx().is_some_and(|id| {
                    cx.global_flags[id.index()] & (bald_reloc_scan::GF_IFUNC | GF_INTERPOSABLE)
                        == (bald_reloc_scan::GF_IFUNC | GF_INTERPOSABLE)
                }))
        {
            match A::IFUNC {
                Ifunc::Collect | Ifunc::CollectAllocated => {
                    if (A::IFUNC == Ifunc::Collect || alloc)
                        && let Some(t) = ifunc_target(cx.obj, cx.global_flags, site.gidx(), site.target())
                        && !(alloc
                            && !cx.common.lld
                            && cx.common.pic
                            && arch.absolute(class)
                            && direct_ifunc_word(site)?)
                    {
                        out.ifunc_targets.push(t);
                        if alloc
                            && (bald_reloc_scan::canonical_ifunc_address(cx.obj.e_machine, rela.rtype())
                                && match cx.obj.e_machine {
                                    bald_elf_types::EM_ARM => cx.common.lld,
                                    bald_elf_types::EM_PPC64 => {
                                        cx.common.lld && cx.obj.e_flags & 3 == 2
                                            || cx.obj.e_flags & 3 != 2 && !cx.common.pic && !arch.absolute(class)
                                    }
                                    _ => true,
                                }
                                // LLD's ELFv2 PC-relative GOT loads publish
                                // the stub, including the matching data word.
                                || cx.common.lld && cx.obj.e_machine == bald_elf_types::EM_PPC64
                                    && cx.obj.e_flags & 3 == 2 && rela.rtype() == R_PPC64_GOT_PCREL34
                                // ELFv1 TOC references and words share one descriptor.
                                || cx.obj.e_machine == bald_elf_types::EM_PPC64 && cx.obj.e_flags & 3 != 2
                                    && matches!(rela.rtype(), 47..=50 | 63 | 64)
                                // GNU's fixed x86-64 executable publishes an
                                // actually called IFUNC at its canonical PLT.
                                || !cx.common.lld
                                    && !cx.common.pic
                                    && cx.obj.e_machine == bald_elf_types::EM_X86_64
                                    && rela.rtype() == bald_elf_types::R_X86_64_PLT32)
                            // GNU can resolve writable full-width words in place.
                            // Read-only or narrow addresses need a canonical stub.
                            && (cx.common.lld
                                || cx.common.pic
                                || cx.obj.e_machine != bald_elf_types::EM_X86_64
                                || rela.rtype() != bald_elf_types::R_X86_64_64
                                || cx.obj.sections[shndx].sh_flags & bald_elf_types::SHF_WRITE == 0)
                            && (cx.common.lld
                                || cx.obj.e_machine != bald_elf_types::EM_RISCV
                                || matches!(rela.rtype(), bald_elf_types::R_RISCV_HI20 | 46)
                                || !cx.common.pic
                                    && matches!(rela.rtype(), bald_elf_types::R_RISCV_32 | bald_elf_types::R_RISCV_64))
                        {
                            out.canonical_ifuncs.get_or_insert_with(Default::default).push(t);
                        }
                    }
                }
                Ifunc::Refuse(arch_name) => {
                    if ifunc_target(cx.obj, cx.global_flags, site.gidx(), site.target()).is_some() {
                        return Err(bald_reloc_scan::refuse_ifunc(cx.obj, site.si(), arch_name));
                    }
                }
            }
        }
        let consumed = arch.scan(class, &site, section, out)?;
        if consumed != 0 {
            note_consumed(cx, &relas.slice(index + 1..).slice(..consumed), out);
        }
        index += 1 + consumed;
    }
    Ok(())
}

/// GNU resolves a PIC data word directly, without an unused canonical stub.
/// Only actual IFUNC words reach this helper; ordinary scans pay no byte read.
#[cold]
fn direct_ifunc_word(site: Site<'_>) -> Result<bool> {
    use bald_elf_types::{EM_386, EM_ARM, EM_PPC, EM_PPC64, EM_RISCV, EM_X86_64};
    if site.rela.r_addend != 0 {
        return Ok(false);
    }
    Ok(match site.cx.obj.e_machine {
        EM_X86_64 | EM_RISCV => true,
        EM_PPC | EM_PPC64 if site.cx.obj.e_machine == EM_PPC || site.cx.obj.e_flags & 3 == 2 => {
            site.gidx().is_some_and(|id| site.cx.common.preemptible.contains(&id))
        }
        EM_386 | EM_ARM => {
            let bytes = site.section_bytes()?;
            let offset = usize::try_from(site.rela.r_offset).unwrap_or(usize::MAX);
            offset.checked_add(4).and_then(|end| bytes.get(offset..end)) == Some(&[0; 4])
        }
        _ => false,
    })
}

/// A relocation a relaxed sequence consumed (the `__tls_get_addr` call an
/// executable's general- or local-dynamic TLS access drops) is still a
/// live section's reference: an import it names stays in `.dynsym`, as
/// LLD marks it used before relaxing and GNU ld keeps it too.
#[cold]
#[inline(never)]
pub fn note_consumed(cx: &FileCx<'_>, relas: &Relocations<'_>, out: &mut Demands) {
    for rela in relas {
        if let Some(global) = cx.global(rela.sym() as usize)
            && cx.global_flags[global.index()] & bald_reloc_scan::GF_DYNAMIC != 0
        {
            out.relaxed_imports.push(global);
        }
    }
}
