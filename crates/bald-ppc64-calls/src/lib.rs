//! The ppc64 call plan of each `bl` in a laid-out link: the one view both
//! the thunk planner and the relocation writer ask, so the thunks planned
//! are the thunks the calls take.

use anyhow::Result;
use bald_elf::{STT_GNU_IFUNC, STT_SECTION};
use bald_elf_abi::Rela;
use bald_elf_ppc64::{
    R_PPC64_REL24, R_PPC64_REL24_NOTOC, R_PPC64_TLSGD, R_PPC64_TLSLD, iplt_count, iplt_notoc_shift,
    iplt_toc_shift, plt_notoc_shift,
};
use bald_input_types::{GlobalId, ObjectFile, SymbolId, SymbolValue};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{PLT_ENTRY_SIZE, PltSlotId};
use bald_reloc_scan::{GF_IFUNC, GF_INTERPOSABLE};
use bald_reloc_scan_ppc64::calls::{CallPlan, CallSite, plan_call};
use bald_reloc_scan_ppc64::{TlsForm, gd_form, ld_form, marker_insn, section_has_tls_markers};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;

/// The PLT's call stubs.
#[derive(Clone, Copy)]
pub struct PltStubs<'a> {
    /// The first call stub (entry 0's).
    pub first: u64,
    pub map: &'a FxHashMap<GlobalId, PltSlotId>,
}

/// Everything a call's plan depends on.
#[derive(Clone, Copy)]
pub struct Calls<'a, 'link> {
    pub resolution: &'a Resolution<'link>,
    pub values: &'a [&'link [SymbolValue]],
    pub global_flags: &'a [u8],
    pub shared: bool,
    pub plt: Option<PltStubs<'a>>,
    /// `.iplt`'s address and IFUNC count.
    pub iplt: Option<(u64, u64)>,
}

impl<'a, 'link> Calls<'a, 'link> {
    /// The PLT and IFUNC stubs from the laid-out sections.
    pub fn new(
        resolution: &'a Resolution<'link>,
        values: &'a [&'link [SymbolValue]],
        global_flags: &'a [u8],
        shared: bool,
        outsecs: &[OutputSection],
        plt: Option<(u64, &'a FxHashMap<GlobalId, PltSlotId>)>,
    ) -> Self {
        let iplt = outsecs
            .iter()
            .find(|section| &*section.name == b".iplt")
            .map(|section| (section.addr, iplt_count(section.size)));
        Calls {
            resolution,
            values,
            global_flags,
            shared,
            plt: plt.map(|(first, map)| PltStubs { first, map }),
            iplt,
        }
    }

    fn global(&self, file: usize, obj: &ObjectFile, sym: usize) -> Option<GlobalId> {
        (sym >= obj.first_global)
            .then(|| self.resolution.file_globals[file][sym - obj.first_global])
    }

    /// The flag byte of the global `sym` names, zero for a local.
    pub fn flags(&self, file: usize, obj: &ObjectFile, sym: usize) -> u8 {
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
                let stub = (stub as i64 + rela.r_addend) as u64;
                Some((stub, stub + plt_notoc_shift(plt.map.len() as u64)))
            })
            .flatten();
        let ifunc = if sym >= obj.first_global {
            flags & GF_IFUNC != 0
        } else {
            symbol.sym_type() == STT_GNU_IFUNC
        };
        // An IFUNC's value is its `.iplt` address stub.
        let stubs = plt.or_else(|| {
            let (_, count) = self.iplt.filter(|_| ifunc)?;
            Some((
                value + iplt_toc_shift(count),
                value + iplt_notoc_shift(count),
            ))
        });
        let st_other = match (symbol.sym_type(), sym >= obj.first_global) {
            (STT_SECTION, _) => 0,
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

    /// Each call of one section that branches somewhere, as (offset, thunk
    /// key): what the thunk planner measures. Calls a TLS rewrite removes
    /// and calls to an undefined weak function (which branch to themselves)
    /// are left out.
    pub fn section_calls(
        &self,
        file: usize,
        obj: &ObjectFile,
        relas: &[Rela],
        mut push: impl FnMut(u64, u64),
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
            let mut markers = || *markers.get_or_insert_with(|| section_has_tls_markers(relas));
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
                R_PPC64_REL24 | R_PPC64_REL24_NOTOC if relaxed_call != Some(rela.r_offset) => {
                    let Some(value) = values[sym].get() else {
                        continue;
                    };
                    let value = (value as i64 + rela.r_addend) as u64;
                    let Some(plan) = self.plan(file, obj, rela, sym, value) else {
                        continue;
                    };
                    if plan.target == 0 && obj.symbols[sym].is_undef() {
                        continue;
                    }
                    push(rela.r_offset, plan.thunk_key(rtype == R_PPC64_REL24_NOTOC));
                }
                _ => {}
            }
        }
        Ok(())
    }
}
