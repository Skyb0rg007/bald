use bald_input_types::LazySym;
use bald_resolve_extract_types::wrap::{forces_wrapper, real_root};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

struct Input<'a>(&'a [LazySym<'a>]);
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "eager.o",
            data: &[],
            syms: self.0,
            meta: &[],
            lazy: false,
        }
    }
}
#[test]
fn lazy_wrappers_inherit_weak_binding_but_unused_lazy_originals_are_strong() {
    let weak = [LazySym::WeakUndef(b"foo")];
    let strong = [LazySym::StrongUndef(b"foo")];
    let defined_weak = [LazySym::Def(b"foo")];
    assert!(forces_wrapper::<Input<'_>>(&[], b"foo", true, false));
    assert!(!forces_wrapper::<Input<'_>>(&[], b"foo", false, false));
    assert!(!forces_wrapper(&[Input(&weak)], b"foo", true, false));
    assert!(forces_wrapper(
        &[Input(&weak), Input(&strong)],
        b"foo",
        true,
        false
    ));
    assert!(!forces_wrapper(
        &[Input(&strong), Input(&defined_weak)],
        b"foo",
        true,
        false
    ));
    assert!(!forces_wrapper(
        &[Input(&defined_weak), Input(&strong)],
        b"foo",
        false,
        false
    ));
    assert!(!real_root(&[Input(&weak)], b"foo"));
    assert!(real_root(&[Input(&defined_weak)], b"foo"));
    assert!(forces_wrapper(&[Input(&weak)], b"foo", true, true));
    assert!(!forces_wrapper(&[Input(&defined_weak)], b"foo", true, true));
}

struct LazyInput<'a>(&'a [LazySym<'a>]);
impl<'a> ExtractionInput<'a> for LazyInput<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "archive(member.o)",
            data: &[],
            syms: self.0,
            meta: &[],
            lazy: true,
        }
    }
}
#[test]
fn real_demand_waits_for_original_definitions_and_stops_after_extraction() {
    use bald_resolve_extract_types::wrap::late_roots;
    let wrap = ["foo".to_owned()];
    let reference = [LazySym::StrongUndef(b"__real_foo")];
    let provider = [LazySym::StrongDef(b"foo")];
    let files = [LazyInput(&reference), LazyInput(&provider)];
    let roots = late_roots(&files, &[true, false], &wrap);
    assert_eq!(
        roots.iter().map(|n| n.as_bytes()).collect::<Vec<_>>(),
        [b"foo"]
    );
    assert!(late_roots(&files, &[true, true], &wrap).is_empty());
    let weak = [LazySym::WeakUndef(b"__real_foo")];
    assert_eq!(late_roots(&[Input(&weak)], &[true], &wrap).len(), 1);
}

#[test]
fn batched_roots_match_individual_weak_common_and_forced_bindings() {
    use bald_resolve_extract_types::wrap::roots;
    let first = [
        LazySym::StrongUndef(b"a"),
        LazySym::WeakUndef(b"b"),
        LazySym::StrongDef(b"c"),
        LazySym::Def(b"d"),
        LazySym::Def(b"g"),
        LazySym::Def(b"h"),
        LazySym::Common(b"common"),
    ];
    let second = [LazySym::StrongUndef(b"g"), LazySym::StrongDef(b"h")];
    let files = [Input(&first), Input(&second)];
    let wrap: Vec<String> = ["a", "b", "c", "d", "e", "f", "g", "h", "common", "a"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let undefined = vec!["b".into(), "plain".into()];
    let lazy = |name: &[u8]| name == b"e" || name == b"g";
    let mut expected = undefined.clone();
    for name in &wrap {
        if forces_wrapper(&files, name.as_bytes(), lazy(name.as_bytes()), name == "b") {
            expected.push(format!("__wrap_{name}").into());
        }
    }
    assert_eq!(roots(&files, &undefined, &wrap, lazy), expected);
}

#[test]
fn batched_roots_differential_binding_matrix() {
    use bald_resolve_extract_types::wrap::roots;
    let names: [&[u8]; 8] = [b"a", b"b", b"c", b"d", b"e", b"f", b"g", b"h"];
    let wrap: Vec<String> = names
        .iter()
        .map(|name| std::str::from_utf8(name).unwrap().to_owned())
        .collect();
    let mut seed = 1796u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..512 {
        let mut rows: [Vec<LazySym<'_>>; 3] = std::array::from_fn(|_| Vec::new());
        for row in &mut rows {
            for &name in &names {
                let symbol = match next() % 6 {
                    0 => None,
                    1 => Some(LazySym::StrongUndef(name)),
                    2 => Some(LazySym::WeakUndef(name)),
                    3 => Some(LazySym::StrongDef(name)),
                    4 => Some(LazySym::Def(name)),
                    _ => Some(LazySym::Common(name)),
                };
                row.extend(symbol);
            }
        }
        let files: Vec<_> = rows.iter().map(|row| Input(row)).collect();
        let forced: Vec<_> = names.iter().map(|_| next() & 1 != 0).collect();
        let lazy: Vec<_> = names.iter().map(|_| next() & 1 != 0).collect();
        let undefined: Vec<_> = names
            .iter()
            .zip(&forced)
            .filter(|(_, forced)| **forced)
            .map(|(name, _)| (*name).into())
            .collect();
        let mut expected = undefined.clone();
        for (i, name) in wrap.iter().enumerate() {
            if forces_wrapper(&files, name.as_bytes(), lazy[i], forced[i]) {
                expected.push(format!("__wrap_{name}").into());
            }
        }
        let actual = roots(&files, &undefined, &wrap, |name| {
            lazy[names.iter().position(|&n| n == name).unwrap()]
        });
        assert_eq!(actual, expected);
    }
}

#[test]
fn a_satisfied_version_alias_is_not_demanded_repeatedly() {
    use bald_resolve_extract_types::wrap::RealRoots;
    let reference = [LazySym::StrongUndef(b"__real_foo")];
    let provider = [LazySym::StrongDef(b"foo@@V")];
    let files = [LazyInput(&reference), LazyInput(&provider)];
    let mut roots = RealRoots::default();
    let wrap = ["foo".to_owned()];
    assert_eq!(roots.demand(&files, &[true, true], &wrap).len(), 1);
    assert!(roots.demand(&files, &[true, true], &wrap).is_empty());
}

#[test]
fn late_real_demand_preserves_an_existing_weak_original_reference() {
    use bald_resolve_extract_types::wrap::late_roots;
    let refs = [
        LazySym::WeakUndef(b"foo"),
        LazySym::StrongUndef(b"__real_foo"),
    ];
    let provider = [LazySym::StrongDef(b"foo")];
    assert!(late_roots(&[Input(&refs)], &[true], &["foo".into()]).is_empty());
    assert!(late_roots(&[LazyInput(&provider)], &[false], &["foo".into()]).is_empty());
}
