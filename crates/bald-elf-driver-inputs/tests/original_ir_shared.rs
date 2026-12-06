use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_resolve_types::{NSHARDS, Resolution, Shard, StrongReference, intern_extra};
use bald_test_support_resolution::empty_resolution;
#[test]
fn original_ir_definitions_only_answer_unversioned_shared_uses() {
    let storage = LinkStorage::new();
    let hashes = storage.name_hash();
    let mut r = Resolution {
        shards: bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect(), None),
        ..empty_resolution(hashes.keys(), Vec::new())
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
            r.shards = bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect(), None);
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
        Le::put_at::<u16>(&mut bytes, at, value);
    }
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    for (index, kind, flags, offset, size, link, alignment, width) in
        [(1, 3u32, 0u64, 256u64, 4u64, 0u32, 1u64, 0u64), (2, 11, 2, 264, 48, 1, 8, 24)]
    {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at::<u64>(&mut bytes, at + 8, flags);
        Le::put_at::<u64>(&mut bytes, at + 24, offset);
        Le::put_at::<u64>(&mut bytes, at + 32, size);
        Le::put_at::<u32>(&mut bytes, at + 40, link);
        Le::put_at::<u64>(&mut bytes, at + 48, alignment);
        Le::put_at::<u64>(&mut bytes, at + 56, width);
    }
    bytes[256..260].copy_from_slice(b"\0cb\0");
    Le::put_at(&mut bytes, 288, 1u32);
    bytes[292] = 0x12;
    bytes
}
