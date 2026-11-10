use bald_elf_types::Arch;
use bald_layout_insert_contract::group_order;
use bald_script_decls::Insert;
use bald_script_sections::{Command, OutputSection, Sections};

fn pair(second_anchor: &str) -> Sections {
    Sections::from_parsed(
        [".a", ".b"]
            .into_iter()
            .map(|name| Command::Output(Box::new(OutputSection { name: name.into(), ..Default::default() })))
            .collect(),
        vec![],
        vec![
            Insert { start: 0, end: 1, after: true, section: ".b".into() },
            Insert { start: 1, end: 2, after: true, section: second_anchor.into() },
        ],
        vec![],
        vec![],
        vec![],
    )
}

#[test]
fn reciprocal_custom_anchors_are_document_order_in_lld_and_rejected_in_gnu() {
    let mut script = pair(".a");
    assert!(group_order(&script, Arch::X86_64).unwrap_err().to_string().contains("cyclic INSERT"));
    script.lld = true;
    assert_eq!(&*group_order(&script, Arch::X86_64).unwrap(), &[0, 1]);
}

#[test]
fn forward_custom_anchor_orders_only_gnu_by_dependency() {
    let mut script = pair(".text");
    assert_eq!(&*group_order(&script, Arch::X86_64).unwrap(), &[1, 0]);
    script.lld = true;
    assert_eq!(&*group_order(&script, Arch::X86_64).unwrap(), &[0, 1]);
}
