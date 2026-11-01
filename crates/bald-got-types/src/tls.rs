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
