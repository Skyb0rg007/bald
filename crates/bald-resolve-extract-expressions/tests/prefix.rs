use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_expressions::{definitions, prefix};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

struct Member {
    symbols: Vec<LazySym<'static>>,
    metadata: Vec<GsymMeta>,
    rank: u32,
    last_rank: u32,
    name: &'static str,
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
        Self {
            symbols,
            metadata,
            rank: 2,
            last_rank: 2,
            name: "lib.a(member.o)",
        }
    }
}
impl<'link> ExtractionInput<'link> for &'link Member {
    fn rank(&self) -> u32 {
        self.rank
    }
    fn read_until(&self) -> u32 {
        self.last_rank
    }
    fn archive_name_len(&self) -> u32 {
        5
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        let member: &'link Member = self;
        ExtractionView::Summary {
            name: member.name,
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
        assert_eq!(
            prefix::observations(&inputs, &roots, &[], b"provided"),
            Some((selected_reference, false))
        );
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
    assert!(
        prefix::observations(
            &duplicate.iter().collect::<Vec<_>>(),
            &roots,
            &[],
            b"provided"
        )
        .is_none()
    );
    let mut unmarked = Member::new(vec![
        LazySym::StrongDef(b"root"),
        LazySym::WeakUndef(b"provided"),
    ]);
    unmarked.metadata[0].flags = 0;
    assert!(prefix::observations(&[&unmarked], &roots, &[], b"provided").is_none());
    let boundary = ["__start_payload".into()];
    assert!(prefix::observations(&[&duplicate[0]], &boundary, &[], b"provided").is_none());
}

#[test]
fn unknown_ranks_different_archives_and_revisits_keep_exact_replay() {
    let roots = ["root".into()];
    let first = Member::new(vec![LazySym::StrongDef(b"root")]);
    for change in 0..4 {
        let mut second = Member::new(vec![LazySym::StrongDef(b"other")]);
        match change {
            0 => second.rank = 0,
            1 => {
                second.rank = 4;
                second.last_rank = 4;
            }
            2 => second.last_rank = 4,
            3 => second.name = "lib.b(member.o)",
            _ => unreachable!(),
        }
        assert!(prefix::observations(&[&first, &second], &roots, &[], b"provided").is_none());
    }
}
