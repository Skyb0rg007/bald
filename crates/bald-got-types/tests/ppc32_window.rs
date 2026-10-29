use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;

#[test]
fn signed_window_remaps_dense_and_sparse_slots_without_splitting_tls() {
    let keys: Vec<_> = (0..8190)
        .map(|i| GotEntry::Addr(GotTarget::global(GlobalId::from_u32(i))))
        .collect();
    for dense in [false, true] {
        let mut got = GotTable::new(Arch::Ppc32);
        got.size = 4;
        if dense {
            got.reserve(&keys, 8190);
        }
        for &key in &keys {
            got.add(key);
        }
        got.add(GotEntry::TlsLdIndex);
        let old_size = got.size;
        got.arrange_ppc32();
        // Only 32760 bytes precede the header: the 8-byte TLS entry would cross it.
        assert_eq!(got.ppc32_base, 32764);
        assert_eq!(got.size, old_size + 12);
        for (i, key) in keys.iter().copied().enumerate() {
            assert_eq!(got.offset_of(key).unwrap(), i as u64 * 4);
        }
        assert_eq!(got.offset_of(GotEntry::TlsLdIndex).unwrap(), 32776);
    }
}
