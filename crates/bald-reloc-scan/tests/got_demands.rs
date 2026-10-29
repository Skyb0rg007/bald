use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{FileId, GlobalId, SectionRelocationId, SymbolId};
use bald_reloc_scan::ScanResult;
use std::collections::HashSet;

fn scan(got: Vec<GotEntry>) -> Vec<GotEntry> {
    ScanResult {
        got,
        relaxable_got: false,
        ifunc_targets: Vec::new(),
        canonical_ifuncs: None,
        imports: Vec::new(),
        absolute_sites: Vec::new(),
        has_auth_data: false,
        notoc_plt: false,
        toc_base: false,
        relaxed_imports: Vec::new(),
    }
    .deduped()
    .got
}
fn verify(input: Vec<GotEntry>) {
    let mut seen = HashSet::new();
    let expected: Vec<_> = input
        .iter()
        .copied()
        .filter(|key| seen.insert(*key))
        .collect();
    let actual = scan(input);
    assert!(actual == expected);
    assert!(scan(actual.clone()) == actual);
}
#[test]
fn dense_and_sparse_global_streams_keep_first_order_without_namespace_sized_storage() {
    for base in [0, 1_000_000, u32::MAX - 1024] {
        let keys: Vec<_> = (0..512)
            .map(|i| {
                GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(
                    base + (i * 197) % 512,
                )))
            })
            .collect();
        verify(keys.iter().copied().cycle().take(1536).collect());
    }
    verify(
        (0..128)
            .map(|i| GotEntry::Addr(GotTarget::Global(GlobalId::from_u32((i % 13) * 1_000_000))))
            .collect(),
    );
}
#[test]
fn mixed_local_tls_addended_and_authenticated_keys_preserve_distinct_entries() {
    let file = FileId::from_u32(2);
    let global = GotTarget::Global(GlobalId::from_u32(99));
    let local = GotTarget::Local(file, SymbolId::from_u32(99));
    let site = SectionRelocationId::from_usize_unchecked(4, 2);
    let entries = vec![
        GotEntry::Addr(global),
        GotEntry::Addr(local),
        GotEntry::TpOff(global),
        GotEntry::TlsDesc(local),
        GotEntry::TlsLdIndex,
        GotEntry::TlsIndex(global),
        GotEntry::DtpOff(local),
        GotEntry::NegTpOff(global),
        GotEntry::AuthAddr(global),
        GotEntry::AuthTlsDesc(local),
        GotEntry::AddrAt(file, site),
        GotEntry::DtpOffAt(file, site),
        GotEntry::TpOffAt(file, site),
    ];
    verify(
        entries
            .iter()
            .copied()
            .cycle()
            .take(entries.len() * 3)
            .collect(),
    );
}
