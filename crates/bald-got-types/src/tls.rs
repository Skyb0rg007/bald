//! Keep instruction addends separate from offsets inside TLS GOT storage.
use crate::{GotEntry, GotTable, GotTarget};

#[derive(Clone, Copy)]
pub enum Addend {
    /// The frontend explicitly discards the symbol offset in this rewrite.
    Ignore,
    /// The ABI defines an address offset (including a PC-relative bias).
    Address,
    /// GNU PPC64 stores S+A in a separately allocated TP-offset slot.
    ThreadOffset,
    /// A symbol-keyed slot cannot safely represent this symbol offset.
    Reject,
}
impl GotTable {
    #[inline]
    pub fn tls_offset(
        &self,
        target: GotTarget,
        kind: fn(GotTarget) -> GotEntry,
        addend: i64,
        policy: Addend,
    ) -> anyhow::Result<u64> {
        if addend == 0 || matches!(policy, Addend::Ignore) {
            return self.offset_of(kind(target));
        }
        match policy {
            Addend::Address => Ok(self.offset_of(kind(target))?.wrapping_add_signed(addend)),
            Addend::ThreadOffset => self.tpoff_offset(target, addend),
            Addend::Reject => {
                Err(bald_error::unsupported("TLS GOT relocation with a nonzero symbol addend is not supported"))
            }
            Addend::Ignore => unreachable!(),
        }
    }
}

impl GotTable {
    /// Separate GNU lazy descriptors from protected ordinary GOT storage.
    #[cold]
    pub fn separate_tlsdesc(&mut self, enabled: bool) {
        if !enabled {
            return;
        }
        let entries = std::mem::take(&mut self.entries);
        self.entries.reserve(entries.len());
        self.offsets.clear();
        if let Some(slots) = &mut self.global_addr {
            slots.values_mut().fill(crate::NO_ADDRESS);
        }
        self.size = 0;
        self.tlsdesc_count = 0;
        for &(entry, _) in &entries {
            if !matches!(entry, GotEntry::TlsDesc(_)) {
                self.add(entry);
            }
        }
        let ordinary_size = self.size;
        for &(entry, _) in &entries {
            if matches!(entry, GotEntry::TlsDesc(_)) {
                self.add(entry);
            }
        }
        self.size = ordinary_size + self.word;
    }
    /// Once addresses are final, descriptor lookups use their .got.plt slots.
    #[cold]
    pub fn relocate_tlsdesc(&mut self, delta: u64) {
        let start = self.size - self.word;
        for (entry, offset) in &mut self.entries {
            if matches!(entry, GotEntry::TlsDesc(_)) {
                *offset = delta.wrapping_add(*offset - start);
                *self.offsets.get_mut(entry).expect("interned TLS descriptor") = *offset;
            }
        }
    }
}
