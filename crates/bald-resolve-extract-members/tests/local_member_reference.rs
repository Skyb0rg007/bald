use bald_input_name::NameHashContext;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_members::symbols::append_references;
use bald_resolve_extract_members::{MemberResolver, resolve_lazy_members};
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_lazy_table::{Definition, build_lazy_table, raise_definition_state};
use bald_resolve_types::{name_confirm, name_hash};

/// A member's non-default reference requires an output definition whether a
/// shared provider is read before the member or after its reference is queued.
#[test]
fn member_local_references_require_regular_definitions_at_queue_pop() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let users = [LazySym::StrongDef(b"entry"), LazySym::StrongUndef(b"local"), LazySym::StrongUndef(b"plain")];
    let definitions = [LazySym::StrongDef(b"local"), LazySym::StrongDef(b"plain")];
    let metadata = |names: &[(&[u8], u32)]| {
        names
            .iter()
            .map(|(name, flags)| GsymMeta {
                len: name.len() as u32,
                flags: *flags,
                h: name_hash(name),
                c: name_confirm(keys, name),
            })
            .collect::<Vec<_>>()
    };
    let references = metadata(&[(b"entry", 0), (b"local", GsymMeta::LOCAL_REFERENCE), (b"plain", 0)]);
    let provided = metadata(&[(b"local", 0), (b"plain", 0)]);
    let members = [
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "use.a(member.o)",
            archive_name_len: 5,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &users,
            meta: &references,
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "defs.a(member.o)",
            archive_name_len: 6,
            rank: 2,
            read_until: Default::default(),
            data: &[],
            syms: &definitions,
            meta: &provided,
        },
    ];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&references[..], 1), (&provided[..], 2)];
    let mut lazy = build_lazy_table(keys, &files, &lazy_metadata);
    lazy.choose_as_lld();
    let shadows = DsoShadows::default();
    let rename = |_: &[u8]| None;
    let resolved = resolve_lazy_members(
        &files,
        MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &lazy,
            rename: &rename,
            has_wrap: false,
            shadows: &shadows,
        },
    );
    let local = lazy.entry_by_name(keys, b"local").unwrap();
    let plain = lazy.entry_by_name(keys, b"plain").unwrap();
    for shared_already_read in [false, true] {
        lazy.reset_states();
        if shared_already_read {
            for entry in [local, plain] {
                raise_definition_state(entry.shared_state(&lazy), Definition::Real);
            }
        }
        let (mut queue, mut causes) = (Vec::new(), Vec::new());
        append_references::<true, _>(
            &lazy,
            &Chosen::default(),
            (&users, &references, resolved.member(0)),
            &rename,
            true,
            0,
            &[true, false],
            &mut queue,
            &mut causes,
        )
        .unwrap();
        assert_eq!(queue.len(), if shared_already_read { 1 } else { 2 });
        for entry in [local, plain] {
            raise_definition_state(entry.shared_state(&lazy), Definition::Real);
        }
        for queued in &mut queue {
            queued.after_provider = true;
        }
        assert_eq!(queue[0].target(), 1);
        assert!(!queue[0].settled(&lazy), "a shared definition cannot settle the local member reference");
        if !shared_already_read {
            assert!(queue[1].settled(&lazy), "ordinary references retain shared binding");
        }
        raise_definition_state(local.state(&lazy), Definition::Weak);
        assert!(queue[0].settled(&lazy), "a weak definition in the output does satisfy the local reference");
    }
}
