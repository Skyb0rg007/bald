use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_phdr_members::phdr_members_with_anchors;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_sections::Sections;

fn parse(declarations: &str, body: &str) -> Sections {
    bald_script_parse::parse_linking_for(
        &format!("PHDRS {{ {declarations} }} SECTIONS {{ {body} }}"),
        None,
        false,
        false,
    )
    .unwrap()
    .sections
    .unwrap()
}
fn output(name: &[u8], command: Option<u32>, size: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: if name == b".text" { 6 } else { 3 },
        sh_type: 1,
        script_command: command.and_then(std::num::NonZeroU32::new),
        align: 1,
        size,
        entsize: 0,
        addr: 0x10000,
        lma: Lma::new(0x10000),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    }
}
fn members(script: &Sections, outputs: &[OutputSection]) -> Vec<Vec<usize>> {
    let order: Vec<_> = (0..outputs.len()).map(OutputSectionId::from_usize_unchecked).collect();
    phdr_members_with_anchors(script, outputs, &order, &[]).unwrap()
}

#[test]
fn rejected_middle_seed_and_final_active_tags_have_distinct_roles() {
    for (declarations, expected) in [
        ("bad PT_LOAD; good PT_LOAD;", vec![vec![0], vec![0, 1]]),
        ("good PT_LOAD; bad PT_LOAD;", vec![vec![1], vec![]]),
        ("meta PT_NULL; bad PT_LOAD; good PT_LOAD;", vec![vec![], vec![], vec![0, 1]]),
        ("meta PT_INTERP; bad PT_LOAD; good PT_LOAD;", vec![vec![], vec![], vec![0, 1]]),
    ] {
        let script =
            parse(declarations, ".text : { *(.text) } .drop : ONLY_IF_RW { *(.text) } :bad .data : { *(.data) } :good");
        script.decide_constraints(&[(false, vec![1])]);
        assert_eq!(members(&script, &[output(b".text", Some(1), 1), output(b".data", Some(3), 1)]), expected);
    }
}

#[test]
fn ordinary_forward_prefix_is_duplicated_across_declarations() {
    let script = parse(
        "bad PT_LOAD; good PT_LOAD;",
        ".text : { *(.text) } .rodata : { *(.rodata) } :bad .data : { *(.data) } :good",
    );
    assert_eq!(
        members(&script, &[output(b".text", Some(1), 1), output(b".rodata", Some(2), 1), output(b".data", Some(3), 1)]),
        vec![vec![0, 1], vec![0, 2]]
    );
}

#[test]
fn only_a_future_rejected_tag_can_seed_the_prefix() {
    for tag in ["bad", "NONE"] {
        let script = parse("bad PT_LOAD;", &format!(".text : {{ *(.text) }} .drop : ONLY_IF_RW {{ *(.text) }} :{tag}"));
        script.decide_constraints(&[(false, vec![1])]);
        assert_eq!(
            members(&script, &[output(b".text", Some(1), 1)]),
            if tag == "bad" { vec![vec![0]] } else { vec![vec![]] }
        );
        let script = parse("bad PT_LOAD;", &format!(".drop : ONLY_IF_RW {{ *(.text) }} :{tag} .text : {{ *(.text) }}"));
        script.decide_constraints(&[(false, vec![0])]);
        assert!(
            phdr_members_with_anchors(&script, &[output(b".text", Some(2), 1)], &[OutputSectionId::from_u32(0)], &[])
                .unwrap_err()
                .to_string()
                .contains("no sections assigned to phdrs")
        );
    }
}

#[test]
fn trailing_active_empty_none_changes_the_next_declarations_prefix() {
    let script = parse(
        "bad PT_LOAD; good PT_LOAD;",
        ".text : { *(.text) } .data : { *(.data) } :bad .empty : { *(.missing) } :NONE",
    );
    assert_eq!(
        members(&script, &[output(b".text", Some(1), 1), output(b".data", Some(2), 1)]),
        vec![vec![0, 1], vec![]]
    );
}

#[test]
fn stripped_zero_input_seeds_state_and_keep_retains_its_anchor() {
    for present in [false, true] {
        for keep in [false, true] {
            let selector = if keep { "KEEP(*(.zero))" } else { "*(.zero)" };
            let script = parse(
                "bad PT_LOAD; good PT_LOAD;",
                &format!(
                    ".zero : {{ {selector} }} .drop : ONLY_IF_RW {{ *(.text) }} :bad .text : {{ *(.text) }} .data : {{ *(.data) }} :good"
                ),
            );
            script.decide_constraints(&[(false, vec![1])]);
            let mut zero = output(b".zero", Some(1), 0);
            zero.inputs = if present { HostedInputs::ORDINARY } else { HostedInputs::NONE };
            zero.inputs.set_boundary(present && keep);
            let outputs = [zero, output(b".text", Some(3), 1), output(b".data", Some(4), 1)];
            let order: Vec<_> =
                (usize::from(!(present && keep))..3).map(OutputSectionId::from_usize_unchecked).collect();
            let expected = if !present {
                vec![vec![], vec![1, 2]]
            } else if keep {
                vec![vec![0, 1], vec![0, 1, 2]]
            } else {
                vec![vec![1], vec![1, 2]]
            };
            assert_eq!(phdr_members_with_anchors(&script, &outputs, &order, &[]).unwrap(), expected);
        }
    }
}

#[test]
fn positional_default_prefix_ignores_appended_orphan_anchors() {
    let mut script = parse(
        "bad PT_LOAD; middle PT_LOAD; good PT_LOAD;",
        ".first : { BYTE(1) } :bad .middle : { BYTE(2) } :middle .last : { BYTE(3) } :good",
    );
    script.default_precedes = true;
    let outputs = [
        output(b".text", None, 1),
        output(b".first", Some(1), 1),
        output(b".middle", Some(2), 1),
        output(b".last", Some(3), 1),
    ];
    let order: Vec<_> = (0..4).map(OutputSectionId::from_usize_unchecked).collect();
    assert_eq!(
        phdr_members_with_anchors(&script, &outputs, &order, &[0, 0, 1, 2]).unwrap(),
        vec![vec![0, 1], vec![2], vec![0, 3]]
    );
}
