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

/// An executable's own TLS module is 1. GNU retains a loader lookup on
/// older targets except ARM/RISC-V, LoongArch, and fixed SH executables.
#[inline]
pub fn own_module_dynamic(arch: bald_elf_types::Arch, lld: bool, shared: bool, pie: bool) -> bool {
    shared || !(lld || arch.is_riscv() || arch.is_arm() || arch.is_loongarch() || arch.is_sh4() && !pie)
}
