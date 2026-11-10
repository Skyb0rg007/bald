use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::expressions::{Provide, Read};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_script_opening::{Commands, State};
use bald_script_name::Name;

#[test]
fn accepted_default_waits_for_rhs_without_suppressing_expression_archive_demand() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [LazySym::StrongDef(b"fallback")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"fallback"), c: name_confirm(keys, b"fallback"), len: 8, flags: 0 }];
    let member = MemberUnit {
        has_deplibs: false,
        grouped: Default::default(),
        name: "lib.a(fallback.o)",
        archive_name_len: 5,
        rank: 2,
        read_until: Default::default(),
        data: &[],
        syms: &symbols,
        meta: &metadata,
    };
    let files = [LoadedFile::Lazy(&member)];
    let lazy = build_lazy_table(keys, &files, &[(metadata.as_slice(), 1)]);
    let definitions = [(b"fallback".to_vec(), 0, true)];
    let values = [Provide {
        name: "fallback".into(),
        position: 0,
        unconditional: false,
        reads: vec![Read { name: "generic".into(), position: 0, scan_position: 0, guard: None }],
    }];
    let roots = [Name::from("fallback")];
    let mut state = State::new(
        keys,
        &files,
        &lazy,
        &|_| None,
        Commands { definitions: &definitions, values: &values, externs: &[], reads: &[], positions: &[] },
        roots.iter(),
        |_| None,
    )
    .unwrap();
    state.advance(lazy.order(), lazy.order().boundary(0, None));
    let entry = lazy.entry_by_name(keys, b"fallback").unwrap();
    let mut queued = QueueEntry::new(&lazy, entry, false);
    assert!(
        state.allows(lazy.order(), &queued, None),
        "ordinary references still permit an archive override when RHS unavailable"
    );
    queued.expression = true;
    assert!(
        state.allows(lazy.order(), &queued, None),
        "an accepted but unready default leaves expression archive demand unresolved"
    );
    assert_eq!(state.provided(), Some(vec![(b"fallback".to_vec(), 0)]));
}

#[test]
fn earlier_accepted_default_rhs_activates_the_later_default_without_a_tracked_read() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [LazySym::StrongDef(b"fallback"), LazySym::StrongDef(b"generic")];
    let metadata = symbols.map(|symbol| GsymMeta {
        h: name_bytes_hash(symbol.name()),
        c: name_confirm(keys, symbol.name()),
        len: symbol.name().len() as u32,
        flags: 0,
    });
    let member = MemberUnit {
        has_deplibs: false,
        grouped: Default::default(),
        name: "lib.a(fallback.o)",
        archive_name_len: 5,
        rank: 2,
        read_until: Default::default(),
        data: &[],
        syms: &symbols,
        meta: &metadata,
    };
    let files = [LoadedFile::Lazy(&member)];
    let lazy = build_lazy_table(keys, &files, &[(metadata.as_slice(), 2)]);
    let definitions = [(b"handler".to_vec(), 0, true), (b"fallback".to_vec(), 0, true)];
    let provide = |name: &str, target: &str| Provide {
        name: name.into(),
        position: 0,
        unconditional: false,
        reads: vec![Read { name: target.into(), position: 0, scan_position: 0, guard: None }],
    };
    let values = [provide("handler", "fallback"), provide("fallback", "generic")];
    let roots = [Name::from("handler")];
    let mut state = State::new(
        keys,
        &files,
        &lazy,
        &|_| None,
        Commands { definitions: &definitions, values: &values, externs: &[], reads: &[], positions: &[] },
        roots.iter(),
        |_| None,
    )
    .unwrap();
    state.advance(lazy.order(), lazy.order().boundary(0, None));
    let mut provided = state.provided().unwrap();
    provided.sort();
    assert_eq!(provided, [(b"fallback".to_vec(), 0), (b"handler".to_vec(), 0)]);
}
