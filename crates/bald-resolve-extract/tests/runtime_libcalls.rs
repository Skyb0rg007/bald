use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LtoUnit, RawInput};
use bald_resolve_extract::select_raw_recorded;
use bald_resolve_extract_types::{LtoObjects, Roots, Selection};
use bald_resolve_types::{name_confirm, name_hash};
use bald_script_name::Name;

fn select(symbols: &[&[LazySym<'_>]], libcalls: &[&str]) -> Selection {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let metadata: Vec<Vec<_>> = symbols
        .iter()
        .map(|symbols| {
            symbols
                .iter()
                .map(|symbol| {
                    let name = match symbol {
                        LazySym::Def(name)
                        | LazySym::StrongDef(name)
                        | LazySym::Common(name)
                        | LazySym::StrongUndef(name)
                        | LazySym::WeakUndef(name) => *name,
                    };
                    GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) }
                })
                .collect()
        })
        .collect();
    let inputs: Vec<_> = symbols
        .iter()
        .zip(&metadata)
        .enumerate()
        .map(|(index, (&syms, meta))| LtoUnit {
            has_object_only: false,
            grouped: false.into(),
            name: ["main.o", "a.a(first.o)", "b.a(second.o)", "c.a(third.o)"][index],
            archive_name_len: if index == 0 { 0 } else { 3 },
            archive_offset: None,
            rank: index as u32 * 2,
            data: &[],
            syms: Some(syms),
            meta,
            lazy: index != 0,
        })
        .collect();
    let raw: Vec<_> = inputs.iter().map(RawInput::Lto).collect();
    let libcalls: Vec<_> = libcalls.iter().map(|&name| Name::from(name)).collect();
    select_raw_recorded(
        &storage,
        &raw,
        Roots { ld_lld: true, lto: LtoObjects { libcalls: &libcalls, ..Default::default() }, ..Default::default() },
        None,
    )
    .unwrap()
    .unwrap()
}

#[test]
fn an_earlier_libcall_member_publishes_all_its_definitions() {
    let selected = select(
        &[&[], &[LazySym::StrongDef(b"memset")], &[LazySym::StrongDef(b"memcpy"), LazySym::StrongDef(b"memset")]],
        &["memcpy", "memset"],
    );
    assert_eq!(selected.live, [true, false, true]);
    assert_eq!(selected.order, [2]);
}

#[test]
fn ordinary_dependencies_publish_before_the_next_libcall() {
    let selected = select(
        &[
            &[],
            &[LazySym::StrongDef(b"memset")],
            &[LazySym::StrongDef(b"memcpy"), LazySym::StrongUndef(b"helper")],
            &[LazySym::StrongDef(b"helper"), LazySym::StrongDef(b"memset")],
        ],
        &["memcpy", "memset"],
    );
    assert_eq!(selected.live, [true, false, true, true]);
    assert_eq!(selected.order, [2, 3]);
}

#[test]
fn independent_runtime_members_keep_the_supplied_runtime_order() {
    let selected = select(
        &[&[], &[LazySym::StrongDef(b"memset")], &[LazySym::StrongDef(b"memmove")], &[LazySym::StrongDef(b"memcpy")]],
        &["memcpy", "memmove", "memset"],
    );
    assert_eq!(selected.order, [3, 2, 1]);
}
