use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;
use bald_reloc_scan_loop::demands::Demands;

fn demands(keys: Vec<GotEntry>) -> Demands {
    let mut result = Demands::new();
    result.got = keys;
    result
}

#[test]
fn deferred_global_streams_match_public_deduplication_after_filtering_and_multi_file_merge() {
    let keys: Vec<_> =
        (0..192).map(|i| GotEntry::Addr(GotTarget::Global(GlobalId::from_u32((i * 197) % 64)))).collect();
    let mut merged = GotTable::new(bald_elf_types::Arch::LoongArch64);
    let mut scalar = GotTable::new(bald_elf_types::Arch::LoongArch64);
    for input in [keys.clone(), keys.iter().rev().copied().collect()] {
        let public = demands(input.clone()).finish();
        assert!(!public.deferred_global_addresses);
        assert_eq!(public.got.len(), 64);
        let pending = demands(input).finish_for_got_merge(70);
        assert!(pending.deferred_global_addresses);
        assert_eq!(pending.got.len(), 192);
        if merged.entries.is_empty() {
            merged.reserve_deferred_global_addresses(&pending.got, 70);
        }
        assert!(merged.extend_global_targets(
            pending.got.iter().map(|key| {
                let GotEntry::Addr(GotTarget::Global(global)) = key else { unreachable!() };
                *global
            }),
            |id| id.get() % 7 != 0
        ));
        for key in public.got {
            let GotEntry::Addr(GotTarget::Global(global)) = key else { unreachable!() };
            if global.get() % 7 != 0 {
                scalar.add(key);
            }
        }
        assert!(merged.entries == scalar.entries);
        assert_eq!(merged.size, scalar.size);
        assert!(merged.entries.capacity() <= 128);
    }
    let normalized = demands(keys).finish_for_got_merge(70).deduped();
    assert!(!normalized.deferred_global_addresses);
    assert_eq!(normalized.got.len(), 64);
}

#[test]
fn mixed_small_and_sparse_streams_keep_the_public_finish_contract() {
    let global = GotTarget::Global(GlobalId::from_u32(0));
    for input in [
        vec![GotEntry::Addr(global); 8],
        (0..128).map(|i| if i % 2 == 0 { GotEntry::Addr(global) } else { GotEntry::TpOff(global) }).collect(),
        vec![GotEntry::Addr(global); 128],
    ] {
        let ordinary = demands(input.clone()).finish();
        let pending = demands(input).finish_for_got_merge(100_000);
        assert!(!pending.deferred_global_addresses);
        assert!(ordinary.got == pending.got);
    }
    let repeated = demands(vec![GotEntry::Addr(global); 4096]).finish_for_got_merge(1024);
    assert!(!repeated.deferred_global_addresses);
    assert!(repeated.got == [GotEntry::Addr(global)]);
}

#[test]
fn cardinality_hash_collisions_reject_without_overestimating_unique_keys() {
    let collisions: Vec<_> = (0..64).map(|i| GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(i * 512)))).collect();
    assert!(!bald_got_types::bounded_global_prefix(&collisions, 32768));
    let pending = demands(collisions.clone()).finish_for_got_merge(32768);
    assert!(!pending.deferred_global_addresses);
    assert!(pending.got == collisions);
}
