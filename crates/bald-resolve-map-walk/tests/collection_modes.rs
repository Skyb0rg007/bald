use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_queue::REAL_DEF;
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_map_walk::MapWalk;
use std::sync::atomic::Ordering;

#[test]
fn serial_and_parallel_common_collection_preserve_full_map_history() {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    pool.install(|| {
        for count in [5, 256] {
            for has_common in [false, true] {
                let context = NameHashContext::default();
                let keys = context.keys();
                let metadata = [GsymMeta {
                    h: name_bytes_hash(b"shared"),
                    c: name_confirm(keys, b"shared"),
                    len: 6,
                    flags: 0,
                }];
                let definition_symbols = [LazySym::StrongDef(b"shared")];
                let common_symbols = [LazySym::Common(b"shared")];
                let definition = MemberUnit {
                    has_deplibs: false,
                    name: "lib.a(member)",
                    archive_name_len: 5,
                    rank: 2,
                    read_until: Default::default(),
                    data: &[],
                    syms: &definition_symbols,
                    meta: &metadata,
                };
                let common = MemberUnit {
                    syms: &common_symbols,
                    read_until: Default::default(),
                    ..definition
                };
                let mut files: Vec<_> = (0..count).map(|_| LoadedFile::Lazy(&definition)).collect();
                if has_common {
                    files[count - 1] = LoadedFile::Lazy(&common);
                }
                let counts = vec![(metadata.as_slice(), 1); count];
                let lazy = build_lazy_table(keys, &files, &counts);
                let entry = lazy.entry_by_name(keys, b"shared").unwrap();
                entry.state(&lazy).store(REAL_DEF, Ordering::Relaxed);
                let entries = [Some(entry)];
                let members = |index: usize| {
                    let member = if has_common && index == count - 1 {
                        &common
                    } else {
                        &definition
                    };
                    Some((member.syms, member.meta, entries.as_slice()))
                };
                let mut tracked = MapWalk::default();
                tracked.track_commons(keys, &files, &lazy, &|_| None);
                let mut complete = MapWalk::default();
                for target in 0..count {
                    let step = (lazy.order().read(target), 0, target);
                    tracked.advance(&lazy, &members, step, &[]);
                    complete.advance(&lazy, &members, step, &[]);
                }
                for member in 0..count {
                    assert_eq!(tracked.skipped(entry.key(), member), has_common);
                    if has_common {
                        assert_eq!(
                            tracked.skipped(entry.key(), member),
                            complete.skipped(entry.key(), member)
                        );
                    }
                }
            }
        }
    });
}
