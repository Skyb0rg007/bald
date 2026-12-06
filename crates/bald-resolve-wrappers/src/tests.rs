use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::{FileId, InputSymbolId, SymbolId};
use bald_resolve_types::{
    Definition, NSHARDS, RANK_STRONG, RANK_WEAK, Shard, StrongReference, intern_extra, lookup_gidx,
};

#[test]
fn strong_ir_binding_survives_codegen_weakening_without_promoting_the_definition() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut shards = bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::with_capacity_in(0, ArenaAlloc::new(&storage))).collect(), None);
    let mut globals = Vec::new();
    let original = intern_extra(&mut shards, &mut globals, keys, b"foo");
    let file = FileId::from_u32(0);
    globals[original.index()].rank = RANK_WEAK;
    globals[original.index()].def = Definition::Section(InputSymbolId::new(file, SymbolId::from_u32(1)));
    super::intern(&storage, keys, &mut shards, &mut globals, &["foo".to_owned()], &[b"foo".to_vec()]);
    let wrapper = lookup_gidx(&shards, keys, b"__wrap_foo").unwrap();
    assert_eq!(globals[wrapper.index()].strong_reference(), Some(StrongReference::File(file)));
    assert_eq!(globals[original.index()].rank, RANK_WEAK);
    assert!(globals[original.index()].strong_reference().is_none());
}

#[test]
fn weak_binding_and_independent_wrapper_demands_survive_interning() {
    let file = FileId::from_usize_unchecked(0);
    for rank in [RANK_WEAK, RANK_STRONG] {
        for section in [false, true] {
            for original_demand in [None, Some(StrongReference::File(file)), Some(StrongReference::Forced)] {
                for direct in [None, Some(StrongReference::File(file)), Some(StrongReference::Forced)] {
                    let storage = LinkStorage::new();
                    let keys = storage.name_hash().keys();
                    let mut shards =
                        bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::with_capacity_in(0, ArenaAlloc::new(&storage))).collect(), None);
                    let mut globals = Vec::new();
                    let original = intern_extra(&mut shards, &mut globals, keys, b"foo");
                    let wrapper = intern_extra(&mut shards, &mut globals, keys, b"__wrap_foo");
                    globals[original.index()].rank = rank;
                    globals[original.index()].set_strong_ref(original_demand);
                    globals[original.index()].def = if section {
                        Definition::Section(InputSymbolId::new(file, SymbolId::from_u32(1)))
                    } else {
                        Definition::Absolute { value: 1, size: 0, sym_type: 0, version_name: false }
                    };
                    globals[wrapper.index()].set_strong_ref(direct);
                    super::intern(&storage, keys, &mut shards, &mut globals, &["foo".to_owned()], &[]);
                    assert_eq!(lookup_gidx(&shards, keys, b"__wrap_foo"), Some(wrapper));
                    let transferred = if rank == RANK_WEAK {
                        None
                    } else if section {
                        original_demand.or(Some(StrongReference::File(file)))
                    } else {
                        original_demand
                    };
                    assert_eq!(globals[wrapper.index()].strong_ref(), direct.or(transferred));
                }
            }
        }
    }
}

#[test]
fn forcing_a_real_alias_promotes_the_original_after_capturing_wrapper_binding() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut shards = bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::with_capacity_in(0, ArenaAlloc::new(&storage))).collect(), None);
    let mut globals = Vec::new();
    let original = intern_extra(&mut shards, &mut globals, keys, b"foo");
    globals[original.index()].rank = RANK_WEAK;
    globals[original.index()].def = Definition::Section(InputSymbolId::new(FileId::from_u32(0), SymbolId::from_u32(1)));
    super::intern(&storage, keys, &mut shards, &mut globals, &["foo".to_owned()], &[]);
    let wrapper = lookup_gidx(&shards, keys, b"__wrap_foo").unwrap();
    assert!(globals[wrapper.index()].strong_reference().is_none());
    assert!(super::roots::real(&shards, keys, &mut globals, &[], &["foo".into()], &["foo".to_owned()]).is_none());
    assert_eq!(globals[original.index()].rank, RANK_WEAK);
    let roots =
        super::roots::real(&shards, keys, &mut globals, &[], &["__real_foo".into()], &["foo".to_owned()]).unwrap();
    assert_eq!(roots[0].as_bytes(), b"foo");
    assert_eq!(globals[original.index()].rank, RANK_STRONG);
    assert!(globals[wrapper.index()].strong_reference().is_none());
}
