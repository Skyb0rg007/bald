//! The ppc64 call plan of each `bl` in a laid-out link: the one view both
//! the thunk planner and the relocation writer ask, so the thunks planned
//! are the thunks the calls take.
//!
//! In ELFv1 a function symbol names its descriptor in `.opd`, so a call
//! first finds the code the descriptor points at: the value of the
//! descriptor's own `R_PPC64_ADDR64`, in whichever file defines it.

use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_ppc64::{
    R_PPC64_REL14, R_PPC64_REL14_BRNTAKEN, R_PPC64_REL14_BRTAKEN, R_PPC64_REL24,
    R_PPC64_REL24_NOTOC, R_PPC64_TLSGD, R_PPC64_TLSLD, V1_DESCRIPTOR, iplt_count, iplt_notoc_shift,
    iplt_toc_shift, local_entry_offset, plt_notoc_shift, preserves_r2,
};
use bald_elf_ppc64_abi::R_PPC64_ADDR64;
use bald_elf_types::{STT_GNU_IFUNC, STT_SECTION};
use bald_input_types::{FileRef, GlobalId, ObjectFile, SymbolId, SymbolValue};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{PLT_ENTRY_SIZE, PltSlotId};
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_IFUNC, GF_INTERPOSABLE};
use bald_reloc_scan_ppc64::calls::{CallPlan, CallSite, plan_call};
use bald_reloc_scan_ppc64::{TlsForm, gd_form, ld_form, marker_insn, section_has_tls_markers};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

/// The PLT's call stubs.
#[derive(Clone, Copy)]
pub struct PltStubs<'a> {
    /// The first call stub (entry 0's).
    first: u64,
    map: &'a FxHashMap<GlobalId, PltSlotId>,
}

/// Everything a call's plan depends on.
#[derive(Clone, Copy)]
pub struct Calls<'a, 'link> {
    resolution: &'a Resolution<'link>,
    values: &'a [&'link [SymbolValue]],
    symbol_flags: &'a [&'link [u8]],
    global_flags: &'a [u8],
    shared: bool,
    plt: Option<PltStubs<'a>>,
    /// `.iplt`'s address and IFUNC count.
    iplt: Option<(u64, u64)>,
    /// ELFv1: the input objects, to read a callee's descriptor wherever it
    /// is defined, and `.igot`'s address (an IFUNC's value is its slot).
    v1: Option<(&'a [FileRef<'link>], u64)>,
}

impl<'a, 'link> Calls<'a, 'link> {
    /// The PLT and IFUNC stubs from the laid-out sections.
    pub fn new(
        resolution: &'a Resolution<'link>,
        symbols: (&'a [&'link [SymbolValue]], &'a [&'link [u8]]),
        global_flags: &'a [u8],
        shared: bool,
        outsecs: &[OutputSection],
        plt: Option<(u64, &'a FxHashMap<GlobalId, PltSlotId>)>,
        v1: bool,
    ) -> Self {
        let (values, symbol_flags) = symbols;
        let find = |name: &[u8]| outsecs.iter().find(|section| &*section.name == name);
        let iplt = find(b".iplt").map(|section| {
            let count = if v1 {
                bald_elf_ppc64::v1_iplt_count(section.size)
            } else {
                iplt_count(section.size)
            };
            (section.addr, count)
        });
        Calls {
            resolution,
            values,
            symbol_flags,
            global_flags,
            shared,
            plt: plt.map(|(first, map)| PltStubs { first, map }),
            iplt,
            v1: v1.then(|| (&[][..], find(b".igot").map_or(0, |igot| igot.addr))),
        }
    }

    /// The input objects an ELFv1 call reads its callee's descriptor from.
    pub fn with_files(self, files: &'a [FileRef<'link>]) -> Self {
        Calls {
            v1: self.v1.map(|(_, igot)| (files, igot)),
            ..self
        }
    }

    /// ELFv1: where a call to `sym` plus `addend` branches when `sym` names
    /// a function's descriptor in `.opd` — the value of the descriptor's
    /// `R_PPC64_ADDR64`, plus the addend (a section symbol's addend picks
    /// the descriptor instead). `None` when `sym` is no descriptor: a label
    /// in code, an import, an IFUNC (whose value is its `.igot` slot).
    #[inline]
    pub fn code_address(
        &self,
        file: usize,
        obj: &ObjectFile,
        sym: usize,
        addend: i64,
    ) -> Result<Option<u64>> {
        if self.v1.is_none() {
            return Ok(None);
        }
        self.descriptor_address(file, obj, sym, addend)
    }

    fn descriptor_address(
        &self,
        file: usize,
        obj: &ObjectFile,
        sym: usize,
        addend: i64,
    ) -> Result<Option<u64>> {
        let Some((files, _)) = self.v1 else {
            return Ok(None);
        };
        let (def_file, def_obj, def_sym) = match self.global(file, obj, sym) {
            Some(mut global) => {
                // A GNU script's `alias = sf` names the same descriptor.
                // Chase only recorded aliases, never unrelated equal addresses.
                for _ in 0..self.resolution.script_symbols.len() {
                    let Some(target) = self.resolution.script_symbol(global).and_then(|s| s.alias)
                    else {
                        break;
                    };
                    global = target;
                }
                match self.resolution.globals[global.index()].def {
                    Definition::Section(r) => match files.get(r.file.index()) {
                        Some(def) => (r.file.index(), *def, r.sym.index()),
                        None => return Ok(None),
                    },
                    Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => return Ok(None),
                }
            }
            None => (file, obj, sym),
        };
        let symbol = &def_obj.symbols[def_sym];
        if symbol.sym_type() == STT_GNU_IFUNC {
            return Ok(None);
        }
        let Some(shndx) = def_obj.sym_real_section(def_sym).map(|s| s.index()) else {
            return Ok(None);
        };
        if def_obj.section_name(&def_obj.sections[shndx]) != b".opd" {
            return Ok(None);
        }
        let (at, extra) = match symbol.sym_type() {
            STT_SECTION => (symbol.st_value.wrapping_add(addend as u64), 0),
            _ => (symbol.st_value, addend),
        };
        let relas = def_obj.relas_for(shndx)?;
        // Split `.opd` sections are sorted; a whole one may not be.
        let first = relas.partition_point(|r| r.r_offset < at);
        let Some(rela) = relas
            .slice(first..)
            .iter()
            .take_while(|r| r.r_offset == at)
            .chain(relas)
            .find(|r| r.r_offset == at && r.rtype() == R_PPC64_ADDR64)
        else {
            bail!(
                "{}: a call names `{}`, which is no function descriptor in {}'s .opd",
                obj.name,
                String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym])),
                def_obj.name
            );
        };
        let target = SymbolId::from_u32(rela.sym()).index();
        let code = self.values[def_file]
            .get(target)
            .and_then(|value| value.get(self.symbol_flags[def_file][target]))
            .unwrap_or(0);
        Ok(Some(
            code.wrapping_add(rela.r_addend as u64)
                .wrapping_add(extra as u64),
        ))
    }

    fn global(&self, file: usize, obj: &ObjectFile, sym: usize) -> Option<GlobalId> {
        (sym >= obj.first_global)
            .then(|| self.resolution.file_globals[file][sym - obj.first_global])
    }

    /// The flag byte of the global `sym` names, zero for a local.
    fn flags(&self, file: usize, obj: &ObjectFile, sym: usize) -> u8 {
        self.global(file, obj, sym)
            .map_or(0, |g| self.global_flags[g.index()])
    }

    /// Plan the call `rela` makes to `sym`, whose value plus addend is
    /// `value`. `None` means the callee's local-entry field is reserved.
    pub fn plan(
        &self,
        file: usize,
        obj: &ObjectFile,
        rela: &Rela,
        sym: usize,
        value: u64,
    ) -> Option<CallPlan> {
        let notoc = rela.rtype() == R_PPC64_REL24_NOTOC;
        let flags = self.flags(file, obj, sym);
        let symbol = &obj.symbols[sym];
        let plt = (flags & GF_INTERPOSABLE != 0)
            .then(|| {
                let plt = self.plt?;
                let slot = plt.map.get(&self.global(file, obj, sym)?)?;
                let stub = plt.first + slot.byte_offset(PLT_ENTRY_SIZE);
                let stub = stub.wrapping_add_signed(rela.r_addend);
                Some((
                    stub,
                    stub.wrapping_add(plt_notoc_shift(plt.map.len() as u64)),
                ))
            })
            .flatten();
        let ifunc = if sym >= obj.first_global {
            flags & GF_IFUNC != 0
        } else {
            symbol.sym_type() == STT_GNU_IFUNC
        };
        // An IFUNC's value is its `.iplt` address stub — or in ELFv1 its
        // `.igot` descriptor slot, whose call stub is at the same index.
        let stubs = plt.or_else(|| {
            let (iplt, count) = self.iplt.filter(|_| ifunc)?;
            if let Some((_, igot)) = self.v1 {
                let index = value.wrapping_sub(igot) / V1_DESCRIPTOR;
                let stub = iplt.wrapping_add(index.wrapping_mul(16));
                return Some((stub, stub));
            }
            Some((
                value.wrapping_add(iplt_toc_shift(count)),
                value.wrapping_add(iplt_notoc_shift(count)),
            ))
        });
        let st_other = match (symbol.sym_type(), sym >= obj.first_global) {
            (STT_SECTION, _) => 0,
            (_, true)
                if self.global(file, obj, sym).is_some_and(|g| {
                    matches!(
                        self.resolution.globals[g.index()].def,
                        Definition::WeakUndef
                    )
                }) =>
            {
                0
            }
            (_, true) => flags,
            (_, false) => symbol.st_other,
        };
        plan_call(CallSite {
            notoc,
            value,
            st_other,
            stubs,
        })
    }

    /// A conditional branch also enters a function at its local entry (or
    /// at the code named by an ELFv1 descriptor). A call requiring TOC
    /// interworking cannot be encoded as an unassisted conditional branch.
    #[inline(always)]
    pub fn local_branch(
        &self,
        file: usize,
        obj: &ObjectFile,
        rela: &Rela,
        sym: usize,
        value: u64,
    ) -> Result<u64> {
        let value = self
            .code_address(file, obj, sym, rela.r_addend)?
            .unwrap_or(value)
            & !3;
        let symbol = &obj.symbols[sym];
        let flags = self.flags(file, obj, sym);
        let global = sym >= obj.first_global;
        let ifunc = if global {
            flags & GF_IFUNC != 0
        } else {
            symbol.sym_type() == STT_GNU_IFUNC
        };
        if flags & GF_INTERPOSABLE == 0 && !ifunc {
            let other = if symbol.sym_type() == STT_SECTION
                || global
                    && self.global(file, obj, sym).is_some_and(|g| {
                        matches!(
                            self.resolution.globals[g.index()].def,
                            Definition::WeakUndef
                        )
                    }) {
                0
            } else if global {
                flags
            } else {
                symbol.st_other
            };
            let local = local_entry_offset(other).ok_or_else(|| {
                bald_error::unsupported("ppc64 conditional branch has a reserved local entry")
            })?;
            if preserves_r2(other) {
                return Ok(value.wrapping_add(local));
            }
        }
        // A preemptible function this file defines is reached through its
        // PLT stub with nothing to restore r2, as a recursive call may be.
        let here = flags & GF_INTERPOSABLE != 0 && !symbol.is_undef();
        self.conditional_interworking(file, obj, rela, (sym, here), value)
    }

    fn conditional_interworking(
        &self,
        file: usize,
        obj: &ObjectFile,
        rela: &Rela,
        (sym, here): (usize, bool),
        value: u64,
    ) -> Result<u64> {
        let plan = self.plan(file, obj, rela, sym, value).ok_or_else(|| {
            bald_error::unsupported("ppc64 conditional branch has a reserved local entry")
        })?;
        if plan.forced.is_some() || plan.restore_r2 && !here && !obj.symbols[sym].is_undef() {
            bail!(
                "{}: ppc64 conditional branch requires a TOC interworking stub",
                obj.name
            );
        }
        Ok(plan.target)
    }

    /// Each call of one section that branches somewhere, as (offset, thunk
    /// key): what the thunk planner measures. Calls a TLS rewrite removes
    /// and calls to an undefined weak function (which branch to themselves)
    /// are left out.
    pub fn section_calls(
        &self,
        file: usize,
        obj: &ObjectFile,
        relas: &Relocations<'_>,
        mut push: impl FnMut(u64, u64, bool, bool),
    ) -> Result<()> {
        let values = self.values[file];
        let mut markers = None;
        let mut relaxed_call = None;
        for rela in relas {
            let rtype = rela.rtype();
            let sym = SymbolId::from_u32(rela.sym()).index();
            if sym >= obj.symbols.len() {
                continue;
            }
            let mut markers =
                || *markers.get_or_insert_with(|| section_has_tls_markers(obj, relas));
            match rtype {
                R_PPC64_TLSGD => {
                    let interposable = self.flags(file, obj, sym) & GF_INTERPOSABLE != 0;
                    if gd_form(self.shared, interposable, markers()) != TlsForm::Keep {
                        relaxed_call = Some(marker_insn(rela.r_offset));
                    }
                }
                R_PPC64_TLSLD => {
                    if ld_form(self.shared, markers()) != TlsForm::Keep {
                        relaxed_call = Some(marker_insn(rela.r_offset));
                    }
                }
                R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => {
                    let Some(value) = values[sym].get(self.symbol_flags[file][sym]) else {
                        continue;
                    };
                    let target = self.local_branch(
                        file,
                        obj,
                        &rela,
                        sym,
                        value.wrapping_add_signed(rela.r_addend),
                    )?;
                    push(rela.r_offset, target, false, true);
                }
                R_PPC64_REL24 | R_PPC64_REL24_NOTOC if relaxed_call != Some(rela.r_offset) => {
                    let Some(value) = values[sym].get(self.symbol_flags[file][sym]) else {
                        continue;
                    };
                    let value = self
                        .code_address(file, obj, sym, rela.r_addend)?
                        .unwrap_or(value.wrapping_add_signed(rela.r_addend));
                    let Some(plan) = self.plan(file, obj, &rela, sym, value) else {
                        continue;
                    };
                    if plan.target & 3 != 0 {
                        anyhow::bail!(
                            "{}: ppc64 branch target {:#x} is not 4-byte aligned",
                            obj.name,
                            plan.target
                        );
                    }
                    if plan.target == 0 && obj.symbols[sym].is_undef() {
                        continue;
                    }
                    push(
                        rela.r_offset,
                        plan.thunk_key(rtype == R_PPC64_REL24_NOTOC),
                        plan.forced.is_some(),
                        false,
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// GNU auto enables new stubs only when an input uses prefixed PC-relative code.
pub fn power10_stubs(mode: Option<bool>, lld: bool, files: &[FileRef<'_>]) -> bool {
    mode.unwrap_or_else(|| {
        lld || files.iter().any(|file| {
            (0..file.sections.len()).any(|i| {
                file.relas_for(i).is_ok_and(|relas| {
                    relas
                        .iter()
                        .any(|rela| matches!(rela.rtype(), 132..=135 | 146..=150))
                })
            })
        })
    })
}
