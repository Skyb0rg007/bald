use bald_input_name::{NameHashContext, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_members::metadata::conditional_definitions;
use bald_resolve_extract_members::{MemberResolver, resolve_lazy_members};
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::name_hash;

#[test]
fn activation_guard_retains_lto_group_and_default_version_collisions() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let first = [LazySym::StrongDef(b"collision")];
    let last = [LazySym::StrongDef(b"collision"), LazySym::Common(b"common")];
    let versioned = [LazySym::StrongDef(b"versioned@@V1")];
    let metadata = |names: &[&[u8]]| {
        names
            .iter()
            .map(|name| GsymMeta {
                h: name_hash(name),
                c: name_confirm(keys, name),
                len: name.len() as u32,
                flags: if name.windows(2).any(|part| part == b"@@") {
                    GsymMeta::DEFAULT_VERSION
                } else {
                    0
                },
            })
            .collect::<Vec<_>>()
    };
    let a = metadata(&[b"collision"]);
    let b = metadata(&[b"collision", b"common"]);
    let c = metadata(&[b"versioned@@V1"]);
    let member = |syms, meta| MemberUnit {
        has_deplibs: false,
        name: "lib.a(member)",
        archive_name_len: 5,
        rank: 2,
        read_until: Default::default(),
        data: &[],
        syms,
        meta,
    };
    let members = [
        member(&first[..], &a[..]),
        member(&last[..], &b[..]),
        member(&versioned[..], &c[..]),
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&a[..], 1), (&b[..], 2), (&c[..], 1)];
    let table = build_lazy_table(keys, &files, &lazy_metadata);
    let key = table.entry_by_name(keys, b"collision").unwrap().key();
    let mut shadows = DsoShadows::default();
    shadows.needed.insert(key, vec![0]);
    shadows.lto_objects = 0..1;
    shadows.codegen.insert(key);
    let resolved = resolve_lazy_members(
        &files,
        MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &table,
            rename: &|_| None,
            has_wrap: false,
            shadows: &shadows,
        },
    );
    assert!(!conditional_definitions(&files, &[0], &resolved, &shadows));
    assert!(conditional_definitions(&files, &[1], &resolved, &shadows));
    // A group ending at input 0 can also remove member 1. LTO-added
    // references do not exempt the provider from this positional check.
    let mut grouped = shadows.clone();
    grouped.activate_after_group(0, std::iter::once(key));
    assert!(conditional_definitions(&files, &[1], &resolved, &grouped));
    // Default-version aliases conservatively keep replay even if the
    // resolver exposes only the literal versioned table entry.
    assert!(conditional_definitions(
        &files,
        &[2],
        &resolved,
        &DsoShadows::default()
    ));
}
