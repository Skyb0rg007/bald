use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_queue::REAL_DEF;
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_map_walk::MapWalk;
use std::cell::Cell;
use std::sync::atomic::Ordering;

#[test]
fn common_history_keeps_all_provider_members_and_skips_unrelated_archives() {
    for versioned in [false, true] {
        for has_common in [false, true] {
            let context = NameHashContext::default();
            let keys = context.keys();
            let definition = if versioned {
                b"common@@V".as_slice()
            } else {
                b"common".as_slice()
            };
            let symbols = [
                vec![LazySym::StrongDef(definition)],
                vec![LazySym::StrongDef(definition)],
                vec![LazySym::StrongDef(b"unrelated")],
                vec![LazySym::Def(definition)],
                vec![if has_common {
                    LazySym::Common(b"common")
                } else {
                    LazySym::StrongUndef(b"other")
                }],
            ];
            let metadata: Vec<Vec<_>> = symbols
                .iter()
                .map(|symbols| {
                    symbols
                        .iter()
                        .map(|symbol| {
                            let name = match symbol {
                                LazySym::StrongDef(n)
                                | LazySym::Def(n)
                                | LazySym::Common(n)
                                | LazySym::StrongUndef(n)
                                | LazySym::WeakUndef(n) => *n,
                            };
                            GsymMeta {
                                h: name_bytes_hash(name),
                                c: name_confirm(keys, name),
                                len: name.len() as u32,
                                flags: if name.windows(2).any(|part| part == b"@@") {
                                    GsymMeta::DEFAULT_VERSION
                                } else {
                                    0
                                },
                            }
                        })
                        .collect()
                })
                .collect();
            let names = [
                "a.a(first)",
                "a.a(duplicate)",
                "b.a(noise)",
                "c.a(weak)",
                "d.a(latent)",
            ];
            let members: Vec<_> = names
                .iter()
                .enumerate()
                .map(|(index, name)| MemberUnit {
                    grouped: false.into(),
                    has_deplibs: false,
                    name,
                    archive_name_len: 3,
                    rank: [1, 1, 2, 3, 4][index],
                    read_until: Default::default(),
                    data: &[],
                    syms: &symbols[index],
                    meta: &metadata[index],
                })
                .collect();
            let files: Vec<_> = members.iter().map(LoadedFile::Lazy).collect();
            let counts: Vec<_> = metadata
                .iter()
                .enumerate()
                .map(|(index, meta)| (meta.as_slice(), usize::from(index != 4 || has_common)))
                .collect();
            let lazy = build_lazy_table(keys, &files, &counts);
            let resolved: Vec<Vec<_>> = metadata
                .iter()
                .map(|meta| {
                    meta.iter()
                        .map(|meta| lazy.entry(meta.h, meta.c, meta.len as usize))
                        .collect()
                })
                .collect();
            let common = lazy.entry_by_name(keys, b"common").unwrap();
            common.state(&lazy).store(REAL_DEF, Ordering::Relaxed);
            let calls: Vec<_> = (0..files.len()).map(|_| Cell::new(0)).collect();
            let tracked_members = |index: usize| {
                calls[index].set(calls[index].get() + 1);
                Some((
                    members[index].syms,
                    members[index].meta,
                    resolved[index].as_slice(),
                ))
            };
            let original_members = |index: usize| {
                Some((
                    members[index].syms,
                    members[index].meta,
                    resolved[index].as_slice(),
                ))
            };
            let mut tracked = MapWalk::default();
            tracked.track_commons(keys, &files, &lazy, &|_| None);
            let mut original = MapWalk::default();
            for sweep in 0..2 {
                for target in 0..files.len() {
                    let step = (lazy.order().read(target), sweep, target);
                    tracked.advance(&lazy, &tracked_members, step, &[]);
                    original.advance(&lazy, &original_members, step, &[]);
                    if has_common {
                        for member in 0..files.len() {
                            assert_eq!(
                                tracked.skipped(common.key(), member),
                                original.skipped(common.key(), member),
                                "versioned={versioned}, sweep={sweep}, target={target}, member={member}"
                            );
                        }
                    }
                }
            }
            assert_eq!(calls[2].get(), 0, "unrelated archive was scanned");
            if has_common {
                for index in [0, 1, 3, 4] {
                    assert!(calls[index].get() > 0, "missed provider member {index}");
                }
            } else {
                assert!(calls.iter().all(|count| count.get() == 0));
            }
        }
    }
}
