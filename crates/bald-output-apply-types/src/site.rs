//! One relocation of a copy job as the shared apply loop hands it to a
//! target whose GOT and PLT lookups are the plain ones (m68k, SH-4).

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_layout_types::GotEntry;
use bald_resolve_types::Resolution;

use crate::{DynamicLayout, Job, RelocationLayout};

/// One relocation as the shared apply loop sees it, with S (merge
/// fragments and deferred values resolved) and A already computed.
pub struct Site<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub rela: &'a Rela,
    /// Set when linking a shared library.
    pub shared_dyn: Option<&'a DynamicLayout<'a>>,
    pub symbol: i64,
    pub addend: i64,
}

/// Which GOT entry a relocation names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotSlot {
    Addr,
    TpOff,
    TlsIndex,
    TlsLdIndex,
}

impl Site<'_, '_> {
    /// The address of the GOT entry of `kind` this relocation names.
    #[inline]
    pub fn got_slot(&self, kind: GotSlot) -> Result<u64> {
        let layout = self.layout;
        let kind = match kind {
            GotSlot::TlsLdIndex => {
                return Ok(layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?);
            }
            GotSlot::Addr => GotEntry::Addr,
            GotSlot::TpOff => GotEntry::TpOff,
            GotSlot::TlsIndex => GotEntry::TlsIndex,
        };
        let id = InputSymbolId::new(self.job.section.file(), SymbolId::from_u32(self.rela.sym()));
        layout.got_slot(self.obj, self.resolution, id, kind)
    }

    /// Call forms name L: preemptible exports and loader-bound weak calls
    /// use the allocated PLT entry while address references retain S.
    #[inline]
    pub fn call_symbol(&self, call: bool) -> i64 {
        if !call {
            return self.symbol;
        }
        let sym_idx = SymbolId::from_u32(self.rela.sym()).index();
        if let Some(index) = sym_idx.checked_sub(self.obj.first_global) {
            let global = || self.resolution.file_globals[self.job.section.file().index()][index];
            if let Some(dynamic) = self.shared_dyn {
                if let Some(address) = dynamic.preemptible_plt(self.layout.outsecs, global()) {
                    return address as i64;
                }
            } else if self.symbol == 0
                && let Some(dynamic) = self.layout.dynamic.as_ref()
                && let Some(address) = dynamic.plt_addr(self.layout.outsecs, global())
            {
                return address as i64;
            }
        }
        self.symbol
    }
}
