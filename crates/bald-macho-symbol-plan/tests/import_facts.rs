use bald_macho_core::DylibUse;
use bald_macho_ids::DylibOrdinal;
use bald_macho_input::parse_bytes;
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_symbol_plan::import_facts;
use bald_macho_types::{CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_UNDF, N_WEAK_REF, Nlist64};
use rustc_hash::FxHashSet;

#[test]
fn tracked_and_untracked_facts_preserve_strength_across_remapped_names() {
    let mut header = [0u8; 32];
    header[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    header[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    header[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
    let mut names = NameTable::default();
    let [optional, promoted, required, forced] =
        [b"_optional".as_slice(), b"_promoted", b"_required", b"_forced"].map(|name| names.intern_unchecked(name));
    let mut objects = Vec::new();
    let mut object_names = ObjectNames::default();
    for bindings in
        [vec![(optional, true), (promoted, true), (forced, false)], vec![(promoted, false), (required, false)]]
    {
        let mut object = parse_bytes("references.o".into(), &header).unwrap();
        object_names.start_object();
        for (name, weak) in bindings {
            object_names.push(name);
            object.symbols.push(Nlist64 {
                n_strx: 0,
                n_type: N_UNDF | N_EXT,
                n_sect: 0,
                n_desc: if weak { N_WEAK_REF } else { 0 },
                n_value: 0,
            });
        }
        objects.push(object);
    }
    object_names.finish();
    let ordinals = [
        (optional, DylibOrdinal::from_raw(1)),
        (promoted, DylibOrdinal::from_raw(1)),
        (required, DylibOrdinal::from_raw(1)),
        (forced, DylibOrdinal::from_raw(2)),
    ]
    .into_iter()
    .collect();
    let uses = [DylibUse::default(), DylibUse { weak: true, ..DylibUse::default() }];
    let expected: FxHashSet<_> = [optional, forced].into_iter().collect();
    for tracked in [false, true] {
        let facts = import_facts(&objects, &uses, &ordinals, &object_names, tracked);
        assert_eq!(facts.weak_imports, expected);
        if tracked {
            assert_eq!(facts.resolved_imports.len(), 5);
            assert_eq!(facts.resolved_imports.iter().filter(|&&name| name == promoted).count(), 2);
            assert!(facts.resolved_imports.contains(&required));
        } else {
            assert_eq!(facts.resolved_imports.capacity(), 0);
        }
    }
    // Alias remapping recomputes strength through the original weak-only
    // path. It must not create an unfiltered replacement history vector.
    object_names.remap(|name| if name == optional { required } else { name });
    let facts = import_facts(&objects, &uses, &ordinals, &object_names, false);
    assert_eq!(facts.weak_imports, [forced].into_iter().collect());
    assert_eq!(facts.resolved_imports.capacity(), 0);
}
