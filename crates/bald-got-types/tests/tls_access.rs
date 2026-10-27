use bald_elf_types::Arch;
use bald_got_types::tls::Addend;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, GlobalId, SectionRelocationId};

#[test]
fn tls_symbol_offsets_never_silently_alias_the_neighboring_slot() {
    let mut got = GotTable::new(Arch::Ppc64);
    let target = GotTarget::global(GlobalId::from_u32(0));
    got.add(GotEntry::TpOff(target));
    got.add(GotEntry::TlsIndex(target));
    got.add_tpoff_at(
        GotEntry::TpOffAt(
            FileId::from_u32(0),
            SectionRelocationId::from_usize_unchecked(1, 0),
        ),
        target,
        8,
    );
    assert_eq!(
        got.tls_offset(target, GotEntry::TpOff, 0, Addend::Reject)
            .unwrap(),
        0
    );
    assert_eq!(
        got.tls_offset(target, GotEntry::TpOff, 8, Addend::Ignore)
            .unwrap(),
        0
    );
    assert_eq!(
        got.tls_offset(target, GotEntry::TpOff, 8, Addend::ThreadOffset)
            .unwrap(),
        24
    );
    assert!(
        got.tls_offset(target, GotEntry::TpOff, 8, Addend::Reject)
            .unwrap_err()
            .to_string()
            .contains("nonzero symbol addend")
    );
    assert!(
        got.tls_offset(target, GotEntry::TpOff, -8, Addend::Reject)
            .is_err()
    );
}
