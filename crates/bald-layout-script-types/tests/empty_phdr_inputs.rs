use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};
use bald_layout_script_types::{LinkerMade, OutSecs, ScriptItem, ScriptSecPlan, update_output_size};
use bald_output_section_bits::HostedInputs;
fn check(ordinary: bool, present: bool, keep: bool) {
    let input = if ordinary { ".zero" } else { ".got" };
    let selector = if keep { format!("KEEP(*({input}))") } else { format!("*({input})") };
    let script=bald_script_parse::parse(&format!("PHDRS {{ bad PT_LOAD; good PT_LOAD; }} SECTIONS {{ .empty 0x8000 : {{ {selector} }} .drop : ONLY_IF_RW {{ *(.text) }} :bad .text 0x10000 : {{ *(.text) }} .data : {{ *(.data) }} :good }}")).unwrap().sections.unwrap();
    script.decide_constraints(&[(false, vec![1])]);
    let mut out = OutSecs::default();
    let empty = out.get_script_sec(b".empty", SHF_ALLOC, SHT_PROGBITS, 0);
    let text = out.get_script_sec(b".text", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 2);
    let data = out.get_script_sec(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 3);
    out.secs[empty].addr = 0x8000;
    out.secs[text].addr = 0x10000;
    out.secs[text].size = 1;
    out.secs[data].addr = 0x10001;
    out.secs[data].size = 1;
    out.secs[empty].inputs = if ordinary && present { HostedInputs::ORDINARY } else { HostedInputs::NONE };
    let made = if !ordinary && present {
        vec![LinkerMade { name: b".got", id: None, size: 0, align: 8, flags: 3, sh_type: 1 }]
    } else {
        vec![]
    };
    let items = if ordinary {
        if present {
            vec![ScriptItem::Input {
                section: bald_input_types::InputSectionId::from_u32(0, 0),
                align: 1,
                advance: 0,
                zero: false,
                scripted: true,
            }]
        } else {
            vec![]
        }
    } else {
        vec![ScriptItem::Synthetic { name: b".got" }]
    };
    let plan = ScriptSecPlan {
        input_policy: if ordinary && present && keep { 2 } else { 0 },
        memory_eligible: true,
        zero_contents: false,
        address_sensitive: false,
        out_sec: empty,
        subalign: None,
        items,
        order_groups: vec![],
    };
    update_output_size(&plan, &mut out.secs[empty], 0, &made, false, &script, 0);
    assert_eq!(out.secs[empty].inputs.boundary(), present && keep, "ordinary={ordinary} present={present} keep={keep}");
    assert_eq!(out.secs[empty].backend_metadata.produced(), !ordinary && present);
    assert_eq!(std::mem::size_of::<bald_layout_merge_types::OutputSection>(), 88);
}
#[test]
fn empty_real_input_seeds_state_while_keep_retains_the_load_anchor() {
    for ordinary in [false, true] {
        for present in [false, true] {
            for keep in [false, true] {
                check(ordinary, present, keep);
            }
        }
    }
}
