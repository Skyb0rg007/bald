use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{FileId, GlobalId, SectionRelocationId, SymbolId};
use bald_reloc_scan::ScanResult;
use std::collections::HashSet;

fn scan(got: Vec<GotEntry>) -> Vec<GotEntry> {
    ScanResult {
        gnu_hidden_calls: None,
        gnu_relaxed_got: None,
        got,
        deferred_global_addresses: false,
        relaxable_got: false,
        narrow_got: false,
        ifunc_targets: Vec::new(),
        canonical_ifuncs: None,
        imports: Vec::new(),
        absolute_sites: Vec::new(),
        has_auth_data: false,
        has_pc_relative_imports: false,
        i386_tls_models: 0,
        notoc_plt: false,
        toc_base: false,
        relaxed_imports: Vec::new(),
    }
    .deduped()
    .got
}
fn verify(input: Vec<GotEntry>) {
    let mut seen = HashSet::new();
    let expected: Vec<_> = input.iter().copied().filter(|key| seen.insert(*key)).collect();
    let actual = scan(input);
    assert!(actual == expected);
    assert!(scan(actual.clone()) == actual);
}
#[test]
fn dense_and_sparse_global_streams_keep_first_order_without_namespace_sized_storage() {
    for base in [0, 1_000_000, u32::MAX - 1024] {
        let keys: Vec<_> =
            (0..512).map(|i| GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(base + (i * 197) % 512)))).collect();
        verify(keys.iter().copied().cycle().take(1536).collect());
    }
    verify((0..128).map(|i| GotEntry::Addr(GotTarget::Global(GlobalId::from_u32((i % 13) * 1_000_000)))).collect());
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
    verify(entries.iter().copied().cycle().take(entries.len() * 3).collect());
}

#[test]
fn local_dense_streams_keep_file_identity_sparse_fallback_and_first_order() {
    for base in [0, 1_000_000, u32::MAX - 1024] {
        let keys: Vec<_> = (0..512)
            .map(|i| GotEntry::Addr(GotTarget::Local(FileId::from_u32(9), SymbolId::from_u32(base + (i * 197) % 512))))
            .collect();
        verify(keys.iter().copied().cycle().take(1536).collect());
    }
    verify(
        (0..128)
            .map(|i| GotEntry::Addr(GotTarget::Local(FileId::from_u32(9), SymbolId::from_u32((i % 13) * 1_000_000))))
            .collect(),
    );
    verify(
        (0..128)
            .map(|i| GotEntry::Addr(GotTarget::Local(FileId::from_u32(i % 2), SymbolId::from_u32(i % 13))))
            .collect(),
    );
}

#[test]
fn monotone_dense_sparse_and_boundary_demands_keep_exact_namespace_order() {
    for ids in [vec![0, 1, 2, 3, 4], vec![0, 17, 1_000_000, u32::MAX - 1, u32::MAX]] {
        for local in [false, true] {
            let keys: Vec<_> = ids
                .iter()
                .copied()
                .map(|id| {
                    GotEntry::Addr(if local {
                        GotTarget::Local(FileId::from_u32(9), SymbolId::from_u32(id))
                    } else {
                        GotTarget::Global(GlobalId::from_u32(id))
                    })
                })
                .collect();
            let repeated: Vec<_> = keys.iter().flat_map(|key| [*key; 3]).collect();
            verify(repeated.clone());
            // A late repeat of the first key must retain the bitmap/hash path.
            verify(repeated.into_iter().chain([keys[0]]).collect());
        }
    }
}

#[test]
fn compacted_prefix_and_late_namespace_mismatch_keep_the_untouched_tail() {
    let global = |i| GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(i)));
    let local = |file, i| GotEntry::Addr(GotTarget::Local(FileId::from_u32(file), SymbolId::from_u32(i)));
    for prefix in [vec![global(0); 12], vec![local(2, 0); 12]] {
        for late in [GotEntry::TlsLdIndex, global(17), local(2, 17), local(3, 17)] {
            let mut keys = prefix.clone();
            keys.extend([late, late, prefix[0], global(0), local(2, 0), late]);
            verify(keys);
        }
    }
}

fn tp(index: u32) -> GotEntry {
    GotEntry::TpOff(GotTarget::Global(GlobalId::from_u32(index)))
}

#[test]
fn tls_demands_keep_first_reference_order_with_repeats() {
    // More than eight demands exercise the public dense-compaction path.
    let entries = vec![tp(4), tp(4), tp(2), tp(7), tp(2), tp(4), tp(3), tp(7), tp(2), tp(3)];
    assert!(scan(entries) == [tp(4), tp(2), tp(7), tp(3)]);
    let sorted = vec![tp(1), tp(1), tp(3), tp(3), tp(10000), tp(10000), tp(10000), tp(10000), tp(10000)];
    assert!(scan(sorted) == [tp(1), tp(3), tp(10000)]);
}

#[test]
fn mixed_slot_kinds_keep_distinct_tls_and_address_demands() {
    let addr = GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(4)));
    let entries = vec![tp(4), tp(4), addr, tp(4), addr, tp(5), tp(4), addr, tp(5), tp(4)];
    assert!(scan(entries) == [tp(4), addr, tp(5)]);
}
