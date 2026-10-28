use bald_elf_reuse::slots::per_target;
use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{FileId, GlobalId, SectionRelocationId};

/// Every slot kind is decided here; a new kind fails to compile until
/// both proof routes bind it.
#[test]
fn every_got_slot_kind_is_bound_by_the_proofs() {
    let target = GotTarget::Global(GlobalId::from_usize_unchecked(3));
    let site = (
        FileId::from_usize_unchecked(1),
        SectionRelocationId::from_usize_unchecked(2, 0),
    );
    let arches = [
        Arch::X86,
        Arch::X86_64,
        Arch::Aarch64,
        Arch::Ppc64,
        Arch::Arm,
    ];
    let entries = [
        GotEntry::Addr(target),
        GotEntry::AddrAt(site.0, site.1),
        GotEntry::TpOff(target),
        GotEntry::NegTpOff(target),
        GotEntry::TlsIndex(target),
        GotEntry::TlsLdIndex,
        GotEntry::TlsDesc(target),
        GotEntry::AuthAddr(target),
        GotEntry::AuthTlsDesc(target),
        GotEntry::DtpOff(target),
        GotEntry::DtpOffAt(site.0, site.1),
    ];
    for (index, entry) in entries.into_iter().enumerate() {
        for arch in arches {
            let keyed = per_target(arch).iter().any(|slot| slot(target) == entry);
            let expected = match entry {
                GotEntry::Addr(_)
                | GotEntry::TpOff(_)
                | GotEntry::TlsIndex(_)
                | GotEntry::TlsDesc(_) => true,
                GotEntry::AuthAddr(_) | GotEntry::AuthTlsDesc(_) => {
                    matches!(arch, Arch::Aarch64 | Arch::Aarch64Be)
                }
                GotEntry::NegTpOff(_) => arch == Arch::X86,
                GotEntry::DtpOff(_) => arch.is_ppc64(),
                // Bound by the module word and by Scope::complete.
                GotEntry::TlsLdIndex
                | GotEntry::AddrAt(..)
                | GotEntry::DtpOffAt(..)
                | GotEntry::TpOffAt(..) => false,
            };
            assert_eq!(keyed, expected, "entry {index} on {arch:?}");
        }
    }
}
