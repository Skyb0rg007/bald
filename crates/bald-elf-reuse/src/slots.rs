//! The per-target GOT slots both relocation proof routes bind.
use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTarget};

type Slot = fn(GotTarget) -> GotEntry;
const COMMON: &[Slot] = &[
    GotEntry::Addr,
    GotEntry::TpOff,
    GotEntry::TlsIndex,
    GotEntry::TlsDesc,
];
const AARCH64: &[Slot] = &[
    GotEntry::Addr,
    GotEntry::TpOff,
    GotEntry::TlsIndex,
    GotEntry::TlsDesc,
    GotEntry::AuthAddr,
    GotEntry::AuthTlsDesc,
];
/// Only the i386 scanner creates negated TP offsets.
const X86: &[Slot] = &[
    GotEntry::Addr,
    GotEntry::TpOff,
    GotEntry::NegTpOff,
    GotEntry::TlsIndex,
    GotEntry::TlsDesc,
];
const PPC64: &[Slot] = &[
    GotEntry::Addr,
    GotEntry::TpOff,
    GotEntry::TlsIndex,
    GotEntry::TlsDesc,
    GotEntry::DtpOff,
];

/// The slot kinds keyed by target that `arch`'s relocations can read. The
/// module-wide `TlsLdIndex` is bound separately, and PPC64 addend sites
/// (`AddrAt`, `DtpOffAt`) are bound by the scope's completed proof.
pub fn per_target(arch: Arch) -> &'static [Slot] {
    if arch.is_aarch64() {
        AARCH64
    } else if arch == Arch::X86 {
        X86
    } else if arch.is_ppc64() {
        PPC64
    } else {
        COMMON
    }
}

/// Ordinary tables use the original proof contributor set even on AArch64.
#[inline]
pub fn per_table(arch: Arch, got: &bald_got_types::GotTable) -> &'static [Slot] {
    if arch == Arch::X86 {
        X86
    } else if arch.is_ppc64() {
        PPC64
    } else if arch.is_aarch64() && !got.authenticated().is_empty() {
        AARCH64
    } else {
        COMMON
    }
}
