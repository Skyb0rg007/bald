use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_expressions::{definitions, prefix};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

struct Member {
    symbols: Vec<LazySym<'static>>,
    metadata: Vec<GsymMeta>,
}
impl Member {
    fn new(symbols: Vec<LazySym<'static>>) -> Self {
        let mut metadata = vec![
            GsymMeta {
                len: 0,
                flags: 0,
                h: 0,
                c: 0
            };
            symbols.len()
        ];
        if let Some(first) = metadata.first_mut() {
            first.flags = GsymMeta::PLAIN_NATIVE_MEMBER;
        }
        Self { symbols, metadata }
    }
}
impl<'link> ExtractionInput<'link> for &'link Member {
    fn rank(&self) -> u32 {
        2
    }
    fn archive_name_len(&self) -> u32 {
        5
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        let member: &'link Member = self;
        ExtractionView::Summary {
            name: "lib.a(member.o)",
            data: &[],
            syms: &member.symbols,
            meta: &member.metadata,
            lazy: true,
        }
    }
}

#[test]
fn provide_observes_selected_strong_closure_and_ignores_dead_references() {
    for selected_reference in [false, true] {
        let members = [
            Member::new(vec![
                LazySym::StrongDef(b"root"),
                LazySym::StrongUndef(b"leaf"),
            ]),
            Member::new(if selected_reference {
                vec![
                    LazySym::StrongDef(b"leaf"),
                    LazySym::StrongUndef(b"provided"),
                ]
            } else {
                vec![LazySym::StrongDef(b"leaf")]
            }),
            Member::new(vec![
                LazySym::StrongDef(b"dead"),
                LazySym::StrongUndef(b"provided"),
            ]),
        ];
        let inputs: Vec<_> = members.iter().collect();
        let roots = ["root".into()];
        let live = prefix::selected(&inputs, &roots, &[]).unwrap();
        assert_eq!(live, [true, true, false]);
        let accepted = definitions::prepare(
            &inputs,
            &[(b"provided".to_vec(), members.len(), true)],
            (&roots, &[]),
            None,
            (false, true),
            |_, _| panic!("certified closure must avoid replay"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(accepted.len(), usize::from(selected_reference));
    }
}

#[test]
fn competing_owners_and_uncertified_metadata_keep_exact_replay() {
    let duplicate = [
        Member::new(vec![LazySym::StrongDef(b"root")]),
        Member::new(vec![LazySym::StrongDef(b"root")]),
    ];
    let roots = ["root".into()];
    assert!(prefix::selected(&duplicate.iter().collect::<Vec<_>>(), &roots, &[]).is_none());
    let mut unmarked = Member::new(vec![
        LazySym::StrongDef(b"root"),
        LazySym::WeakUndef(b"provided"),
    ]);
    unmarked.metadata[0].flags = 0;
    assert!(prefix::selected(&[&unmarked], &roots, &[]).is_none());
    let boundary = ["__start_payload".into()];
    assert!(prefix::selected(&[&duplicate[0]], &boundary, &[]).is_none());
}
