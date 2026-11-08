use bald_input_types::LazySym;
use bald_resolve_extract_expressions::{expand, needs_expansion};
use bald_resolve_extract_types::expressions::{Plan, Provide, Read};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

struct Member(Vec<LazySym<'static>>);
impl<'link> ExtractionInput<'link> for &'link Member {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary { name: "lib.a(member.o)", data: &[], syms: &self.0, meta: &[], lazy: true }
    }
}

fn plan() -> Plan {
    Plan {
        lld: true,
        provides: vec![Provide {
            name: "hook".into(),
            position: 1,
            reads: vec![Read { guard: None, name: "target".into(), position: 1, scan_position: 1 }],
            unconditional: false,
        }],
        ..Default::default()
    }
}

#[test]
fn lazy_definition_activates_lld_provide_until_a_regular_definition_is_selected() {
    let member = Member(vec![LazySym::StrongDef(b"hook"), LazySym::StrongDef(b"target")]);
    let inputs = [&member];
    assert!(needs_expansion(&inputs, &[], &plan()));
    for already_selected in [false, true] {
        let expanded = expand(&inputs, &[], &plan(), |reads| {
            Ok(vec![already_selected || reads.reads.iter().any(|read| read.name.as_bytes() == b"target")])
        })
        .unwrap();
        assert_eq!(expanded.reads.iter().any(|read| read.name.as_bytes() == b"target"), !already_selected);
    }
}

#[test]
fn dead_archive_reference_does_not_activate_lld_provide() {
    let member = Member(vec![LazySym::StrongDef(b"unrelated"), LazySym::StrongUndef(b"hook")]);
    let expanded = expand(&[&member], &[], &plan(), |_| Ok(vec![false])).unwrap();
    assert!(expanded.reads.is_empty());
}

#[test]
fn selected_reference_does_not_read_dead_archive_catalogs() {
    enum Input {
        Root,
        Dead,
    }
    impl<'link> ExtractionInput<'link> for Input {
        fn extraction_view(&self) -> ExtractionView<'_, 'link> {
            match self {
                Self::Root => ExtractionView::Summary {
                    name: "main.o",
                    data: &[],
                    syms: &[LazySym::StrongUndef(b"hook")],
                    meta: &[],
                    lazy: false,
                },
                Self::Dead => panic!("a selected reference already activates the provider"),
            }
        }
    }
    let mut config = plan();
    config.provides.push(Provide { name: "unused".into(), position: 1, reads: Vec::new(), unconditional: false });
    let expanded = expand(&[Input::Root, Input::Dead], &[], &config, |_| Ok(vec![true, false])).unwrap();
    assert!(expanded.reads.iter().any(|read| read.name.as_bytes() == b"target"));
}
