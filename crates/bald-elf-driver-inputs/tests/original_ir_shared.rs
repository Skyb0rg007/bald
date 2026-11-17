use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_resolve_types::{NSHARDS, Resolution, Shard, StrongReference, intern_extra};
#[test]
fn original_ir_definitions_only_answer_unversioned_shared_uses() {
    let storage = LinkStorage::new();
    let hashes = storage.name_hash();
    let mut r = Resolution {
        lld_symbol_ranks: Default::default(),
        lazy_definitions: Default::default(),
        lazy_default_versions: Default::default(),
        name_hash_keys: hashes.keys(),
        globals: Default::default(),
        file_globals: Default::default(),
        shards: (0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect(),
        start_stop_defined: Default::default(),
        start_stop_renamed: Default::default(),
        linker_aliases: Default::default(),
        defsym_aliases: Default::default(),
        has_common: Default::default(),
        undefined: Default::default(),
        undefined_tail: Default::default(),
        positional_history: Default::default(),
        strong_dynamic_references: Default::default(),
        absolute_assigned: Default::default(),
        fixed_assigned: Default::default(),
        moving_absolute_assigned: Default::default(),
        script_symbols: Default::default(),
        dso_name_globals: Default::default(),
        rejected_symbols: Default::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: Default::default(),
        original_script_defs: Default::default(),
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: Default::default(),
        gc_parents: Default::default(),
        undefined_assigned: Default::default(),
        script_sections: Default::default(),
        cross_ref_sections: Default::default(),
    };
    let bytes = consumer();
    let dso = bald_dynamic::SharedObject::parse(&storage, "libl.so".into(), "libl.so", &bytes, false).unwrap();
    let mut dsos = [dso];

    let diagnostics = bald_args_diagnostics::Diagnostics::default();
    let mut count = 0;
    for versioned in [false, true] {
        dsos[0].strong_undefs[0].1 =
            versioned.then_some(bald_dynamic::NeededVersion { name: b"V1", file: b"provider.so" });
        for present in [false, true] {
            r.shards = (0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect();
            r.globals.clear();
            let current = present.then(|| intern_extra(&mut r.shards, &mut r.globals, hashes.keys(), b"cb"));
            for lld in [false, true] {
                for strong in [false, true] {
                    for gc in [false, true] {
                        for name in ["", "cb", "cb@V1", "other"] {
                            if let Some(id) = current {
                                r.globals[id.index()].set_strong_ref(strong.then_some(StrongReference::Forced));
                            }
                            let names = if name.is_empty() { vec![] } else { vec![name.as_bytes().to_vec()] };
                            let answer = bald_elf_driver_inputs::check_shlib_undefined(
                                &diagnostics,
                                "",
                                (&dsos, &[&dsos[0]], lld),
                                &r,
                                (gc, false, &[], &names),
                                false,
                            );
                            let expected = (versioned && lld)
                                || (!versioned
                                    && ((!lld && !gc && present && strong)
                                        || (lld && present && !strong)
                                        || (!lld && (!present || !strong) && name == "cb")));
                            assert_eq!(
                                answer.is_ok(),
                                expected,
                                "lld={lld} strong={strong} gc={gc} name={name} answer={answer:?}"
                            );
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 128);
    println!("{count} actual shared-undefined validator gates passed; ordinary/versioned/LLD failures preserved");
}
// ELF64 shared input with one real strong undefined FUNC cb, no compiler required.
fn consumer() -> Vec<u8> {
    let mut bytes = vec![0u8; 312];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 3)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, kind, flags, offset, size, link, alignment, width) in
        [(1, 3u32, 0u64, 256u64, 4u64, 0u32, 1u64, 0u64), (2, 11, 2, 264, 48, 1, 8, 24)]
    {
        let at = 64 + index * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&alignment.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&width.to_le_bytes());
    }
    bytes[256..260].copy_from_slice(b"\0cb\0");
    bytes[288..292].copy_from_slice(&1u32.to_le_bytes());
    bytes[292] = 0x12;
    bytes
}
